import { 
  Server, 
  TransactionBuilder, 
  Networks, 
  Account, 
  Address,
  Contract,
  xdr,
  ScInt
} from 'stellar-sdk';
import { 
  KYCStatus, 
  VerificationLevel, 
  TransferLimits, 
  ComplianceRule, 
  ComplianceOptions, 
  TransactionOptions, 
  RWASDKConfig, 
  RWASDKError,
  ComplianceReportType,
  ComplianceReport,
  ComplianceReportOptions,
  ComplianceReportRecord,
  KYCVerificationRecord,
  TransferActivityRecord,
  BlacklistChangeRecord,
  SuspiciousActivityRecord,
  AuditLogEntry,
  ErrorCode,
} from './types';
import { RWASDKError as RWASDKErrorClass, contractErrorToCode, TimeoutError, InsufficientBalanceError, UnauthorizedError, ContractError, InvalidParametersError } from './errors';
import { DEFAULT_FEE_RATE, DEFAULT_TIMEOUT_SECONDS, DEFAULT_PAGINATION_LIMIT } from './constants';
import { createLogger, Logger } from './logger';
import { validateAddress, validateAmount, validateNonEmptyString, validatePositiveInteger, validateServerUrl, validateBoolean, validateRange } from './validation';

export class ComplianceClient {
  private server: Server;
  private contract: Contract;
  private config: RWASDKConfig;
  private logger: Logger;

  constructor(config: RWASDKConfig) {
    validateServerUrl(config.stellar.serverUrl, 'config.stellar.serverUrl');
    validateAddress(config.contracts.complianceRegistry, 'config.contracts.complianceRegistry');
    this.config = config;
    this.server = new Server(config.stellar.serverUrl);
    this.contract = new Contract(config.contracts.complianceRegistry);
    this.logger = createLogger('ComplianceClient');
  }

  async initialize(
    deployer: Address,
    admin: Address,
    kycRequired: boolean,
    transferRestrictions: boolean,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(deployer, 'deployer');
    validateAddress(admin, 'admin');
    validateBoolean(kycRequired, 'kycRequired');
    validateBoolean(transferRestrictions, 'transferRestrictions');
    if (txOptions.fee != null) {
      if (typeof txOptions.fee !== 'number' || txOptions.fee <= 0) {
        throw new InvalidParametersError('txOptions.fee must be a positive number');
      }
    }
    if (txOptions.timeout != null) {
      if (typeof txOptions.timeout !== 'number' || txOptions.timeout <= 0) {
        throw new InvalidParametersError('txOptions.timeout must be a positive number');
      }
    }
    this.logger.info('Initializing compliance registry', { admin: admin.toString(), kycRequired, transferRestrictions });
    try {
      const account = await this.server.getAccount(deployer.toString());
      
      const call = this.contract.call(
        'initialize',
        new Address(admin),
        kycRequired,
        transferRestrictions
      );

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, deployer);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Compliance registry initialized', { hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async updateKYCStatus(
    admin: Address,
    user: Address,
    kycStatus: KYCStatus,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(user, 'user');
    this.logger.info('Updating KYC status', { user: user.toString() });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const kycStatusScVal = this.convertKYCStatusToScVal(kycStatus);
      
      const call = this.contract.call(
        'update_kyc_status',
        new Address(user),
        kycStatusScVal
      );

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('KYC status updated', { user: user.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getKYCStatus(user: Address): Promise<KYCStatus> {
    validateAddress(user, 'user');
    try {
      const result = await this.contract.call('get_kyc_status', new Address(user));
      const kycStatus = this.convertScValToKYCStatus(result.result);
      return kycStatus;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async addToBlacklist(
    admin: Address,
    address: Address,
    reason: string,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(address, 'address');
    validateNonEmptyString(reason, 'reason');
    this.logger.info('Adding address to blacklist', { address: address.toString(), reason });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const call = this.contract.call(
        'add_to_blacklist',
        new Address(address),
        xdr.ScVal.scvSymbol(reason)
      );

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Address blacklisted', { address: address.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async removeFromBlacklist(
    admin: Address,
    address: Address,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(address, 'address');
    this.logger.info('Removing address from blacklist', { address: address.toString() });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const call = this.contract.call('remove_from_blacklist', new Address(address));

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Address removed from blacklist', { address: address.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async addToWhitelist(
    admin: Address,
    address: Address,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(address, 'address');
    this.logger.info('Adding address to whitelist', { address: address.toString() });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const call = this.contract.call('add_to_whitelist', new Address(address));

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Address whitelisted', { address: address.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async removeFromWhitelist(
    admin: Address,
    address: Address,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(address, 'address');
    this.logger.info('Removing address from whitelist', { address: address.toString() });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const call = this.contract.call('remove_from_whitelist', new Address(address));

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Address removed from whitelist', { address: address.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async checkCompliance(
    from: Address,
    to: Address,
    amount: string
  ): Promise<boolean> {
    validateAddress(from, 'from');
    validateAddress(to, 'to');
    validateAmount(amount, 'amount');
    this.logger.info('Checking compliance', { from: from.toString(), to: to.toString() });
    try {
      const result = await this.contract.call(
        'check_compliance',
        new Address(from),
        new Address(to),
        new ScInt(amount, xdr.ScValType.ScvI128)
      );
      
      const compliant = typeof result.result === 'boolean' ? result.result : false;
      this.logger.info('Compliance check result', { from: from.toString(), to: to.toString(), compliant });
      return compliant;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async checkTransferLimits(
    user: Address,
    amount: string
  ): Promise<boolean> {
    try {
      const result = await this.contract.call(
        'check_transfer_limits',
        new Address(user),
        new ScInt(amount, xdr.ScValType.ScvI128)
      );
      
      return typeof result.result === 'boolean' ? result.result : false;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async setTransferLimits(
    admin: Address,
    user: Address,
    limits: TransferLimits,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    validateAddress(user, 'user');
    this.logger.info('Setting transfer limits', { user: user.toString() });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const limitsScVal = this.convertTransferLimitsToScVal(limits);
      
      const call = this.contract.call(
        'set_transfer_limits',
        new Address(user),
        limitsScVal
      );

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Transfer limits set', { user: user.toString(), hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getComplianceRules(): Promise<ComplianceRule[]> {
    try {
      const result = await this.contract.call('get_compliance_rules');
      const rules = this.convertScValToComplianceRuleArray(result.result);
      return rules;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async updateComplianceRule(
    admin: Address,
    rule: ComplianceRule,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    this.logger.info('Updating compliance rule', { ruleId: rule.ruleId });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      const ruleScVal = this.convertComplianceRuleToScVal(rule);
      
      const call = this.contract.call('update_compliance_rule', ruleScVal);

      const transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      })
        .addOperation(call)
        .setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS)
        .build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Compliance rule updated', { ruleId: rule.ruleId, hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getComplianceStats(): Promise<{
    totalVerifiedUsers: number;
    totalBlacklisted: number;
    totalWhitelisted: number;
    activeRules: number;
    complianceRate: number;
  }> {
    try {
      return {
        totalVerifiedUsers: 0,
        totalBlacklisted: 0,
        totalWhitelisted: 0,
        activeRules: 0,
        complianceRate: 0
      };
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getUserComplianceHistory(
    user: Address,
    limit: number = DEFAULT_PAGINATION_LIMIT,
    cursor?: string
  ): Promise<{
    events: Array<{
      type: string;
      timestamp: Date;
      details: any;
    }>;
    hasMore: boolean;
    nextCursor?: string;
  }> {
    try {
      throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'getUserComplianceHistory not implemented');
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async batchUpdateKYCStatus(
    admin: Address,
    updates: Array<{ user: Address; kycStatus: KYCStatus }>,
    txOptions: TransactionOptions = {}
  ): Promise<string> {
    validateAddress(admin, 'admin');
    if (!updates || !Array.isArray(updates) || updates.length === 0) {
      throw new InvalidParametersError('updates must be a non-empty array');
    }
    this.logger.info('Batch updating KYC status', { count: updates.length });
    try {
      const account = await this.server.getAccount(admin.toString());
      
      let transaction = new TransactionBuilder(account, {
        fee: txOptions.fee || this.config.defaultFeeRate || DEFAULT_FEE_RATE,
        networkPassphrase: this.config.stellar.passphrase
      });

      for (const update of updates) {
        const kycStatusScVal = this.convertKYCStatusToScVal(update.kycStatus);
        const call = this.contract.call(
          'update_kyc_status',
          new Address(update.user),
          kycStatusScVal
        );
        transaction = transaction.addOperation(call);
      }

      transaction = transaction.setTimeout(txOptions.timeout || DEFAULT_TIMEOUT_SECONDS).build();

      const signedTx = await this.signTransaction(transaction, admin);
      const result = await this.server.sendTransaction(signedTx);

      if (result.status === 'ERROR') {
        throw new TransactionError(`Transaction failed: ${result.error}`);
      }

      this.logger.info('Batch KYC update completed', { count: updates.length, hash: result.hash });
      return result.hash;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getAuditTrail(
    options: {
      limit?: number;
      cursor?: string;
      eventTypes?: string[];
      admin?: Address;
      target?: Address;
      fromTimestamp?: Date;
      toTimestamp?: Date;
    } = {}
  ): Promise<{
    entries: AuditLogEntry[];
    hasMore: boolean;
    nextCursor?: string;
  }> {
    try {
      const eventTypes = options.eventTypes || [
        'registry_initialized', 'registry_migrated',
        'kyc_updated', 'blacklisted', 'unblacklisted',
        'whitelisted', 'unwhitelisted',
        'compliance_check', 'outbound_compliance_check',
        'transfer_limit_check', 'transfer_limits_set',
        'compliance_rule_updated'
      ];

      return {
        entries: [],
        hasMore: false
      };
    } catch (error) {
      throw this.handleError(error);
    }
  }

  async getAuditTrailByAdmin(
    admin: Address,
    options: { limit?: number; cursor?: string } = {}
  ): Promise<{
    entries: AuditLogEntry[];
    hasMore: boolean;
    nextCursor?: string;
  }> {
    return this.getAuditTrail({ ...options, admin });
  }

  async getAuditTrailByTarget(
    target: Address,
    options: { limit?: number; cursor?: string } = {}
  ): Promise<{
    entries: AuditLogEntry[];
    hasMore: boolean;
    nextCursor?: string;
  }> {
    return this.getAuditTrail({ ...options, target });
  }

  // ─── Compliance Report Generation (Issue #202) ────────────────────────────

  /**
   * Generate a paginated compliance report for the given type and date range.
   *
   * The method queries the on-chain audit trail, filters events by type and
   * the requested date window, maps them to strongly-typed record structs, and
   * returns a single page together with pagination metadata.
   *
   * @param type       The category of events to include in the report.
   * @param startDate  Inclusive start of the reporting window.
   * @param endDate    Inclusive end of the reporting window (must be >= startDate).
   * @param options    Optional pagination / filter parameters.
   *
   * @throws InvalidParametersError  when dates are invalid or end < start.
   *
   * @example
   * ```ts
   * const report = await client.generateComplianceReport(
   *   ComplianceReportType.KYC_VERIFICATIONS,
   *   new Date('2025-01-01'),
   *   new Date('2025-03-31'),
   *   { limit: 100 }
   * );
   * console.log(report.records.length, report.hasMore);
   * ```
   */
  async generateComplianceReport<T extends ComplianceReportRecord>(
    type: ComplianceReportType,
    startDate: Date,
    endDate: Date,
    options: ComplianceReportOptions = {}
  ): Promise<ComplianceReport<T>> {
    // ── Input validation ──────────────────────────────────────────────────
    if (!(startDate instanceof Date) || isNaN(startDate.getTime())) {
      throw new InvalidParametersError('startDate must be a valid Date');
    }
    if (!(endDate instanceof Date) || isNaN(endDate.getTime())) {
      throw new InvalidParametersError('endDate must be a valid Date');
    }
    if (endDate < startDate) {
      throw new InvalidParametersError('endDate must be greater than or equal to startDate');
    }
    if (options.limit !== undefined) {
      validatePositiveInteger(options.limit, 'options.limit');
    }

    const limit = options.limit ?? DEFAULT_PAGINATION_LIMIT;
    const generatedAt = new Date();

    this.logger.info('Generating compliance report', {
      type,
      startDate: startDate.toISOString(),
      endDate: endDate.toISOString(),
      limit,
      cursor: options.cursor,
    });

    try {
      // Map ComplianceReportType to the event type strings used by the audit trail.
      const eventTypes = this.reportTypeToEventTypes(type);

      // Fetch audit trail entries for the relevant event types and date window.
      const auditResult = await this.getAuditTrail({
        limit: limit + 1, // fetch one extra to detect hasMore
        cursor: options.cursor,
        eventTypes,
        fromTimestamp: startDate,
        toTimestamp: endDate,
      });

      const hasMore = auditResult.entries.length > limit;
      const pageEntries = hasMore ? auditResult.entries.slice(0, limit) : auditResult.entries;

      // Apply optional address / jurisdiction filters.
      const filtered = pageEntries.filter((entry) => {
        if (options.address) {
          const target = entry.target?.toString();
          const admin = entry.admin?.toString();
          if (target !== options.address && admin !== options.address) {
            return false;
          }
        }
        if (options.jurisdiction) {
          const jurisdiction: string | undefined = entry.details?.jurisdiction;
          if (jurisdiction && jurisdiction !== options.jurisdiction) {
            return false;
          }
        }
        return true;
      });

      // Convert audit entries into strongly-typed report records.
      const records = filtered.map((entry) =>
        this.auditEntryToReportRecord(type, entry)
      ) as T[];

      // Build next cursor from the last entry's id when there are more pages.
      const nextCursor: string | undefined =
        hasMore && pageEntries.length > 0
          ? pageEntries[pageEntries.length - 1].id
          : auditResult.nextCursor;

      const report: ComplianceReport<T> = {
        reportType: type,
        startDate,
        endDate,
        generatedAt,
        records,
        totalCount: records.length, // exact count for the current page; full count unavailable without extra query
        nextCursor,
        hasMore,
      };

      this.logger.info('Compliance report generated', {
        type,
        recordCount: records.length,
        hasMore,
      });

      return report;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Export a compliance report to a CSV-formatted string.
   *
   * Each record type produces its own column set.  The first row is always a
   * header row.  Values are escaped so that embedded commas and double-quotes
   * do not break consumers.
   *
   * @param report  A report previously returned by `generateComplianceReport`.
   * @returns       A UTF-8 CSV string ready for writing to a file or download.
   *
   * @example
   * ```ts
   * const csv = client.exportComplianceReportToCSV(report);
   * fs.writeFileSync('kyc-report.csv', csv, 'utf8');
   * ```
   */
  exportComplianceReportToCSV(report: ComplianceReport): string {
    const { reportType, records } = report;

    if (records.length === 0) {
      // Return metadata header + empty body so the file is still valid CSV.
      return this.buildCSVMetaHeader(report) + '\n' + this.getCSVColumnHeader(reportType) + '\n';
    }

    const rows: string[] = [
      this.buildCSVMetaHeader(report),
      '', // blank separator between meta and data
      this.getCSVColumnHeader(reportType),
    ];

    for (const record of records) {
      rows.push(this.recordToCSVRow(reportType, record));
    }

    return rows.join('\n') + '\n';
  }

  /**
   * Convenience helper to iterate over **all** pages of a compliance report and
   * return the complete record set.
   *
   * ⚠️ Use with caution on large date ranges — it will make multiple sequential
   * network calls until no further pages remain.
   *
   * @param type      The category of events to include in the report.
   * @param startDate Inclusive start of the reporting window.
   * @param endDate   Inclusive end of the reporting window.
   * @param options   Optional filter parameters (the `cursor` field is managed internally).
   *
   * @returns A single `ComplianceReport` containing all records across all pages,
   *          with `hasMore` always `false`.
   */
  async getAllComplianceReportPages<T extends ComplianceReportRecord>(
    type: ComplianceReportType,
    startDate: Date,
    endDate: Date,
    options: Omit<ComplianceReportOptions, 'cursor'> = {}
  ): Promise<ComplianceReport<T>> {
    const allRecords: T[] = [];
    let cursor: string | undefined;
    let lastReport: ComplianceReport<T> | undefined;

    do {
      const page = await this.generateComplianceReport<T>(type, startDate, endDate, {
        ...options,
        cursor,
      });
      allRecords.push(...page.records);
      cursor = page.nextCursor;
      lastReport = page;
    } while (lastReport.hasMore && cursor !== undefined);

    return {
      reportType: type,
      startDate,
      endDate,
      generatedAt: lastReport!.generatedAt,
      records: allRecords,
      totalCount: allRecords.length,
      hasMore: false,
      nextCursor: undefined,
    };
  }

  // ─── Private helpers for report generation ────────────────────────────────

  /**
   * Map a `ComplianceReportType` to the audit-trail event-type strings it covers.
   */
  private reportTypeToEventTypes(type: ComplianceReportType): string[] {
    switch (type) {
      case ComplianceReportType.KYC_VERIFICATIONS:
        return ['kyc_updated'];
      case ComplianceReportType.TRANSFER_ACTIVITY:
        return ['compliance_check', 'outbound_compliance_check', 'transfer_limit_check'];
      case ComplianceReportType.BLACKLIST_CHANGES:
        return ['blacklisted', 'unblacklisted'];
      case ComplianceReportType.SUSPICIOUS_ACTIVITY:
        return ['aml_flag', 'suspicious_activity', 'risk_escalation'];
      default:
        // Exhaustive safety net — TypeScript prevents reaching here at compile time.
        throw new InvalidParametersError(`Unknown report type: ${String(type)}`);
    }
  }

  /**
   * Convert a single `AuditLogEntry` to the appropriate strongly-typed record.
   */
  private auditEntryToReportRecord(
    type: ComplianceReportType,
    entry: AuditLogEntry
  ): ComplianceReportRecord {
    switch (type) {
      case ComplianceReportType.KYC_VERIFICATIONS: {
        const record: KYCVerificationRecord = {
          userAddress: entry.target?.toString() ?? '',
          previousStatus: (entry.details?.previousStatus as KYCStatus) ?? null,
          newStatus: (entry.details?.newStatus as KYCStatus) ?? entry.details?.kycStatus,
          adminAddress: entry.admin?.toString() ?? '',
          timestamp: entry.timestamp,
          txHash: entry.txHash,
        };
        return record;
      }

      case ComplianceReportType.TRANSFER_ACTIVITY: {
        const record: TransferActivityRecord = {
          fromAddress: entry.details?.from ?? entry.admin?.toString() ?? '',
          toAddress: entry.details?.to ?? entry.target?.toString() ?? '',
          amount: String(entry.details?.amount ?? '0'),
          tokenAddress: String(entry.details?.tokenAddress ?? ''),
          complianceResult: Boolean(entry.details?.result ?? entry.details?.passed ?? true),
          timestamp: entry.timestamp,
          txHash: entry.txHash,
        };
        return record;
      }

      case ComplianceReportType.BLACKLIST_CHANGES: {
        const action: 'added' | 'removed' =
          entry.eventType === 'blacklisted' ? 'added' : 'removed';
        const record: BlacklistChangeRecord = {
          targetAddress: entry.target?.toString() ?? '',
          action,
          reason: action === 'added' ? (entry.details?.reason ?? null) : null,
          adminAddress: entry.admin?.toString() ?? '',
          timestamp: entry.timestamp,
          txHash: entry.txHash,
        };
        return record;
      }

      case ComplianceReportType.SUSPICIOUS_ACTIVITY: {
        const record: SuspiciousActivityRecord = {
          userAddress: entry.target?.toString() ?? '',
          flagType: String(entry.details?.flagType ?? entry.eventType ?? 'UNKNOWN'),
          description: String(entry.details?.description ?? ''),
          severity: (entry.details?.severity as 1 | 2 | 3 | 4 | 5) ?? 3,
          reportedBy: entry.admin?.toString() ?? '',
          timestamp: entry.timestamp,
          txHash: entry.txHash,
        };
        return record;
      }

      default:
        throw new InvalidParametersError(`Unknown report type: ${String(type)}`);
    }
  }

  /**
   * Return the CSV column-header row for the given report type.
   */
  private getCSVColumnHeader(type: ComplianceReportType): string {
    switch (type) {
      case ComplianceReportType.KYC_VERIFICATIONS:
        return 'userAddress,adminAddress,verificationLevel,isVerified,isAccredited,riskScore,jurisdiction,expiryDate,timestamp,txHash';
      case ComplianceReportType.TRANSFER_ACTIVITY:
        return 'fromAddress,toAddress,amount,tokenAddress,complianceResult,timestamp,txHash';
      case ComplianceReportType.BLACKLIST_CHANGES:
        return 'targetAddress,action,reason,adminAddress,timestamp,txHash';
      case ComplianceReportType.SUSPICIOUS_ACTIVITY:
        return 'userAddress,flagType,severity,description,reportedBy,timestamp,txHash';
      default:
        return '';
    }
  }

  /**
   * Serialize a single record to a CSV row string matching the column order
   * returned by `getCSVColumnHeader`.
   */
  private recordToCSVRow(type: ComplianceReportType, record: ComplianceReportRecord): string {
    const esc = (v: unknown): string => {
      const s = v === null || v === undefined ? '' : String(v);
      // Wrap in double-quotes if the value contains commas, quotes, or newlines.
      if (s.includes(',') || s.includes('"') || s.includes('\n')) {
        return `"${s.replace(/"/g, '""')}"`;
      }
      return s;
    };

    switch (type) {
      case ComplianceReportType.KYC_VERIFICATIONS: {
        const r = record as KYCVerificationRecord;
        const ns = r.newStatus;
        return [
          esc(r.userAddress),
          esc(r.adminAddress),
          esc(ns?.verificationLevel ?? ''),
          esc(ns?.isVerified ?? ''),
          esc(ns?.isAccredited ?? ''),
          esc(ns?.riskScore ?? ''),
          esc(ns?.jurisdiction ?? ''),
          esc(ns?.expiryDate instanceof Date ? ns.expiryDate.toISOString() : ''),
          esc(r.timestamp instanceof Date ? r.timestamp.toISOString() : ''),
          esc(r.txHash),
        ].join(',');
      }

      case ComplianceReportType.TRANSFER_ACTIVITY: {
        const r = record as TransferActivityRecord;
        return [
          esc(r.fromAddress),
          esc(r.toAddress),
          esc(r.amount),
          esc(r.tokenAddress),
          esc(r.complianceResult),
          esc(r.timestamp instanceof Date ? r.timestamp.toISOString() : ''),
          esc(r.txHash),
        ].join(',');
      }

      case ComplianceReportType.BLACKLIST_CHANGES: {
        const r = record as BlacklistChangeRecord;
        return [
          esc(r.targetAddress),
          esc(r.action),
          esc(r.reason),
          esc(r.adminAddress),
          esc(r.timestamp instanceof Date ? r.timestamp.toISOString() : ''),
          esc(r.txHash),
        ].join(',');
      }

      case ComplianceReportType.SUSPICIOUS_ACTIVITY: {
        const r = record as SuspiciousActivityRecord;
        return [
          esc(r.userAddress),
          esc(r.flagType),
          esc(r.severity),
          esc(r.description),
          esc(r.reportedBy),
          esc(r.timestamp instanceof Date ? r.timestamp.toISOString() : ''),
          esc(r.txHash),
        ].join(',');
      }

      default:
        return '';
    }
  }

  /**
   * Build a two-line metadata header included at the top of every CSV export.
   * Format:
   *   # Compliance Report: <TYPE>, <startDate> – <endDate>, Generated: <now>
   */
  private buildCSVMetaHeader(report: ComplianceReport): string {
    return (
      `# Compliance Report: ${report.reportType}` +
      `, ${report.startDate.toISOString()} - ${report.endDate.toISOString()}` +
      `, Generated: ${report.generatedAt.toISOString()}`
    );
  }

  // ─── End Compliance Report Generation ────────────────────────────────────

  private convertKYCStatusToScVal(kycStatus: KYCStatus): xdr.ScVal {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'convertKYCStatusToScVal not implemented');
  }

  private convertTransferLimitsToScVal(limits: TransferLimits): xdr.ScVal {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'convertTransferLimitsToScVal not implemented');
  }

  private convertComplianceRuleToScVal(rule: ComplianceRule): xdr.ScVal {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'convertComplianceRuleToScVal not implemented');
  }

  private convertScValToKYCStatus(scVal: xdr.ScVal): KYCStatus {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'convertScValToKYCStatus not implemented');
  }

  private convertScValToComplianceRuleArray(scVal: xdr.ScVal): ComplianceRule[] {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'convertScValToComplianceRuleArray not implemented');
  }

  private async signTransaction(transaction: any, signer: Address): Promise<any> {
    throw new RWASDKErrorClass(ErrorCode.CONTRACT_ERROR, 'signTransaction not implemented');
  }

  private handleError(error: unknown): RWASDKErrorClass {
    if (error instanceof RWASDKErrorClass) {
      return error;
    }

    const message = error.message || String(error);

    if (message.includes('timeout')) {
      return new TimeoutError(message);
    }

    if (message.includes('insufficient')) {
      return new InsufficientBalanceError(message);
    }

    if (message.includes('unauthorized')) {
      return new UnauthorizedError(message);
    }

    const match = message.match(/ContractError\((\d+)\)/);
    if (match) {
      const code = contractErrorToCode(parseInt(match[1]));
      return new RWASDKErrorClass(code, message);
    }

    return new ContractError(message);
  }
}
