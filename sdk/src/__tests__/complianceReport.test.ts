/**
 * Unit tests for compliance report generation, CSV export, and pagination.
 * Issue #202: feat(sdk-compliance): Add compliance report generation client methods.
 *
 * The ComplianceClient depends on a live Stellar server.  All network calls are
 * mocked at the module level so tests run completely offline.
 */

import { Address } from 'stellar-sdk';
import { ComplianceClient } from '../complianceClient';
import {
  ComplianceReportType,
  ComplianceReport,
  KYCVerificationRecord,
  TransferActivityRecord,
  BlacklistChangeRecord,
  SuspiciousActivityRecord,
  VerificationLevel,
  RWASDKConfig,
  AuditLogEntry,
} from '../types';
import { InvalidParametersError } from '../errors';

// ── Mocks ─────────────────────────────────────────────────────────────────────

// Prevent real network calls from stellar-sdk.
jest.mock('stellar-sdk', () => {
  const actual = jest.requireActual('stellar-sdk');
  return {
    ...actual,
    Server: jest.fn().mockImplementation(() => ({
      getAccount: jest.fn().mockResolvedValue({ id: 'GC_MOCK', sequenceNumber: () => '0', incrementSequenceNumber: jest.fn() }),
      sendTransaction: jest.fn().mockResolvedValue({ status: 'SUCCESS', hash: 'mock_tx_hash' }),
    })),
    Contract: jest.fn().mockImplementation(() => ({
      call: jest.fn().mockReturnValue({}),
    })),
  };
});

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Minimal valid SDK config that satisfies constructor validation. */
function buildConfig(): RWASDKConfig {
  return {
    stellar: {
      network: 'testnet',
      serverUrl: 'https://horizon-testnet.stellar.org',
      passphrase: 'Test SDF Network ; September 2015',
    },
    contracts: {
      assetFactory: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' as unknown as Address,
      complianceRegistry: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' as unknown as Address,
      dividendDistributor: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' as unknown as Address,
      secondaryMarket: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' as unknown as Address,
      custodyValidator: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' as unknown as Address,
    },
  };
}

/** Make a minimal mock `AuditLogEntry`. */
function makeAuditEntry(overrides: Partial<AuditLogEntry> = {}): AuditLogEntry {
  return {
    id: 'entry-001',
    eventType: 'kyc_updated',
    admin: 'GADMIN' as unknown as Address,
    target: 'GUSER1' as unknown as Address,
    details: {},
    timestamp: new Date('2025-02-15T10:00:00Z'),
    txHash: '0xdeadbeef',
    ...overrides,
  };
}

/** Build a resolved audit trail result. */
function auditResult(entries: AuditLogEntry[], hasMore = false, nextCursor?: string) {
  return Promise.resolve({ entries, hasMore, nextCursor });
}

// ── Dates used across tests ───────────────────────────────────────────────────

const START = new Date('2025-01-01T00:00:00Z');
const END   = new Date('2025-03-31T23:59:59Z');

// ─────────────────────────────────────────────────────────────────────────────
//  generateComplianceReport
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — input validation', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('throws InvalidParametersError when startDate is not a Date', async () => {
    await expect(
      (client as any).generateComplianceReport(
        ComplianceReportType.KYC_VERIFICATIONS,
        'not-a-date' as any,
        END
      )
    ).rejects.toBeInstanceOf(InvalidParametersError);
  });

  it('throws InvalidParametersError when endDate is not a Date', async () => {
    await expect(
      client.generateComplianceReport(
        ComplianceReportType.KYC_VERIFICATIONS,
        START,
        null as any
      )
    ).rejects.toBeInstanceOf(InvalidParametersError);
  });

  it('throws InvalidParametersError when endDate is before startDate', async () => {
    await expect(
      client.generateComplianceReport(
        ComplianceReportType.KYC_VERIFICATIONS,
        END,
        START // reversed
      )
    ).rejects.toBeInstanceOf(InvalidParametersError);
  });

  it('throws InvalidParametersError when limit is zero', async () => {
    await expect(
      client.generateComplianceReport(
        ComplianceReportType.KYC_VERIFICATIONS,
        START,
        END,
        { limit: 0 }
      )
    ).rejects.toBeInstanceOf(InvalidParametersError);
  });

  it('throws InvalidParametersError when limit is negative', async () => {
    await expect(
      client.generateComplianceReport(
        ComplianceReportType.KYC_VERIFICATIONS,
        START,
        END,
        { limit: -5 }
      )
    ).rejects.toBeInstanceOf(InvalidParametersError);
  });

  it('accepts equal startDate and endDate (same-day report)', async () => {
    jest.spyOn(client as any, 'getAuditTrail').mockResolvedValue({ entries: [], hasMore: false });

    const sameDay = new Date('2025-06-15T00:00:00Z');
    const report = await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      sameDay,
      sameDay
    );
    expect(report).toBeDefined();
    expect(report.records).toHaveLength(0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  KYC_VERIFICATIONS
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — KYC_VERIFICATIONS', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('returns a report with correct metadata', async () => {
    jest.spyOn(client as any, 'getAuditTrail').mockResolvedValue({
      entries: [],
      hasMore: false,
    });

    const report = await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END
    );

    expect(report.reportType).toBe(ComplianceReportType.KYC_VERIFICATIONS);
    expect(report.startDate).toEqual(START);
    expect(report.endDate).toEqual(END);
    expect(report.generatedAt).toBeInstanceOf(Date);
    expect(report.records).toEqual([]);
    expect(report.hasMore).toBe(false);
  });

  it('maps audit entries to KYCVerificationRecord correctly', async () => {
    const entry = makeAuditEntry({
      eventType: 'kyc_updated',
      details: {
        newStatus: {
          isVerified: true,
          verificationLevel: VerificationLevel.ENHANCED,
          expiryDate: new Date('2027-01-01'),
          jurisdiction: 'US',
          isAccredited: true,
          riskScore: 2,
          amlFlags: [],
        },
        previousStatus: null,
      },
    });

    jest.spyOn(client as any, 'getAuditTrail').mockResolvedValue({
      entries: [entry],
      hasMore: false,
    });

    const report = await client.generateComplianceReport<KYCVerificationRecord>(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END
    );

    expect(report.records).toHaveLength(1);
    const rec = report.records[0];
    expect(rec.userAddress).toBe(entry.target?.toString());
    expect(rec.adminAddress).toBe(entry.admin?.toString());
    expect(rec.txHash).toBe(entry.txHash);
    expect(rec.timestamp).toEqual(entry.timestamp);
    expect(rec.newStatus.isVerified).toBe(true);
    expect(rec.newStatus.jurisdiction).toBe('US');
    expect(rec.previousStatus).toBeNull();
  });

  it('queries the audit trail with KYC event types', async () => {
    const spy = jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [], hasMore: false });

    await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypes: ['kyc_updated'],
        fromTimestamp: START,
        toTimestamp: END,
      })
    );
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  TRANSFER_ACTIVITY
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — TRANSFER_ACTIVITY', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('maps audit entries to TransferActivityRecord correctly', async () => {
    const entry = makeAuditEntry({
      eventType: 'compliance_check',
      details: {
        from: 'GSENDER',
        to: 'GRECEIVER',
        amount: '5000',
        tokenAddress: 'GTOKEN',
        result: true,
      },
    });

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [entry], hasMore: false });

    const report = await client.generateComplianceReport<TransferActivityRecord>(
      ComplianceReportType.TRANSFER_ACTIVITY,
      START,
      END
    );

    expect(report.records).toHaveLength(1);
    const rec = report.records[0];
    expect(rec.fromAddress).toBe('GSENDER');
    expect(rec.toAddress).toBe('GRECEIVER');
    expect(rec.amount).toBe('5000');
    expect(rec.tokenAddress).toBe('GTOKEN');
    expect(rec.complianceResult).toBe(true);
    expect(rec.txHash).toBe(entry.txHash);
  });

  it('queries the audit trail with transfer event types', async () => {
    const spy = jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [], hasMore: false });

    await client.generateComplianceReport(
      ComplianceReportType.TRANSFER_ACTIVITY,
      START,
      END
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypes: expect.arrayContaining(['compliance_check', 'transfer_limit_check']),
      })
    );
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  BLACKLIST_CHANGES
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — BLACKLIST_CHANGES', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('maps blacklisted event to BlacklistChangeRecord with action=added', async () => {
    const entry = makeAuditEntry({
      eventType: 'blacklisted',
      details: { reason: 'sanctions' },
    });

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [entry], hasMore: false });

    const report = await client.generateComplianceReport<BlacklistChangeRecord>(
      ComplianceReportType.BLACKLIST_CHANGES,
      START,
      END
    );

    const rec = report.records[0];
    expect(rec.action).toBe('added');
    expect(rec.reason).toBe('sanctions');
    expect(rec.targetAddress).toBe(entry.target?.toString());
    expect(rec.adminAddress).toBe(entry.admin?.toString());
  });

  it('maps unblacklisted event to BlacklistChangeRecord with action=removed', async () => {
    const entry = makeAuditEntry({ eventType: 'unblacklisted', details: {} });

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [entry], hasMore: false });

    const report = await client.generateComplianceReport<BlacklistChangeRecord>(
      ComplianceReportType.BLACKLIST_CHANGES,
      START,
      END
    );

    const rec = report.records[0];
    expect(rec.action).toBe('removed');
    expect(rec.reason).toBeNull();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  SUSPICIOUS_ACTIVITY
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — SUSPICIOUS_ACTIVITY', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('maps audit entries to SuspiciousActivityRecord correctly', async () => {
    const entry = makeAuditEntry({
      eventType: 'aml_flag',
      details: {
        flagType: 'HIGH_RISK_TRANSFER',
        description: 'Transfer exceeds AML threshold',
        severity: 4,
      },
    });

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [entry], hasMore: false });

    const report = await client.generateComplianceReport<SuspiciousActivityRecord>(
      ComplianceReportType.SUSPICIOUS_ACTIVITY,
      START,
      END
    );

    const rec = report.records[0];
    expect(rec.flagType).toBe('HIGH_RISK_TRANSFER');
    expect(rec.description).toBe('Transfer exceeds AML threshold');
    expect(rec.severity).toBe(4);
    expect(rec.userAddress).toBe(entry.target?.toString());
    expect(rec.reportedBy).toBe(entry.admin?.toString());
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  Pagination
// ─────────────────────────────────────────────────────────────────────────────

describe('generateComplianceReport — pagination', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('sets hasMore=true when more records are available', async () => {
    // Return limit+1 entries so the method knows there's another page.
    const entries = Array.from({ length: 6 }, (_, i) =>
      makeAuditEntry({ id: `entry-${i}`, eventType: 'kyc_updated' })
    );

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries, hasMore: false });

    const report = await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END,
      { limit: 5 }
    );

    expect(report.hasMore).toBe(true);
    expect(report.records).toHaveLength(5); // only first 5 returned
    expect(report.nextCursor).toBe('entry-4'); // id of last returned entry
  });

  it('sets hasMore=false when fewer records than limit exist', async () => {
    const entries = Array.from({ length: 3 }, (_, i) =>
      makeAuditEntry({ id: `entry-${i}`, eventType: 'kyc_updated' })
    );

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries, hasMore: false });

    const report = await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END,
      { limit: 10 }
    );

    expect(report.hasMore).toBe(false);
    expect(report.records).toHaveLength(3);
    expect(report.nextCursor).toBeUndefined();
  });

  it('forwards the cursor option to getAuditTrail', async () => {
    const spy = jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries: [], hasMore: false });

    await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END,
      { cursor: 'cursor-abc', limit: 10 }
    );

    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ cursor: 'cursor-abc' })
    );
  });

  it('filters by address when options.address is provided', async () => {
    const TARGET = 'GTARGETADDRESS';
    const entries = [
      makeAuditEntry({ id: 'e1', target: TARGET as unknown as Address }),
      makeAuditEntry({ id: 'e2', target: 'GOTHER' as unknown as Address }),
    ];

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries, hasMore: false });

    const report = await client.generateComplianceReport(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END,
      { address: TARGET }
    );

    // Only the entry matching TARGET should be included.
    expect(report.records).toHaveLength(1);
    expect((report.records[0] as KYCVerificationRecord).userAddress).toBe(TARGET);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  getAllComplianceReportPages
// ─────────────────────────────────────────────────────────────────────────────

describe('getAllComplianceReportPages', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  it('accumulates records across multiple pages', async () => {
    const page1Entries = Array.from({ length: 3 }, (_, i) =>
      makeAuditEntry({ id: `p1-${i}`, eventType: 'kyc_updated' })
    );
    const page2Entries = Array.from({ length: 2 }, (_, i) =>
      makeAuditEntry({ id: `p2-${i}`, eventType: 'kyc_updated' })
    );

    // First call: returns 3 entries + signals there's a next page via nextCursor.
    // Second call: returns 2 entries, no more pages.
    const spy = jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValueOnce({ entries: [...page1Entries, makeAuditEntry({ id: 'extra' })], hasMore: false }) // limit+1 trick triggers hasMore
      .mockResolvedValueOnce({ entries: page2Entries, hasMore: false });

    // Use limit=3 so the first page detects hasMore (4 > 3 returned from audit trail).
    const full = await client.getAllComplianceReportPages(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END,
      { limit: 3 }
    );

    expect(full.hasMore).toBe(false);
    expect(full.records.length).toBe(5); // 3 from page 1 + 2 from page 2
    expect(full.totalCount).toBe(5);
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it('works correctly when all records fit in a single page', async () => {
    const entries = [makeAuditEntry()];

    jest
      .spyOn(client as any, 'getAuditTrail')
      .mockResolvedValue({ entries, hasMore: false });

    const full = await client.getAllComplianceReportPages(
      ComplianceReportType.KYC_VERIFICATIONS,
      START,
      END
    );

    expect(full.hasMore).toBe(false);
    expect(full.records).toHaveLength(1);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
//  exportComplianceReportToCSV
// ─────────────────────────────────────────────────────────────────────────────

describe('exportComplianceReportToCSV', () => {
  let client: ComplianceClient;

  beforeEach(() => {
    client = new ComplianceClient(buildConfig());
  });

  /** Build a minimal report fixture of the given type. */
  function makeReport<T extends KYCVerificationRecord | TransferActivityRecord | BlacklistChangeRecord | SuspiciousActivityRecord>(
    type: ComplianceReportType,
    records: T[]
  ): ComplianceReport<T> {
    return {
      reportType: type,
      startDate: START,
      endDate: END,
      generatedAt: new Date('2025-04-01T00:00:00Z'),
      records,
      totalCount: records.length,
      hasMore: false,
    };
  }

  it('returns a non-empty string for an empty record set', () => {
    const report = makeReport(ComplianceReportType.KYC_VERIFICATIONS, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(typeof csv).toBe('string');
    expect(csv.length).toBeGreaterThan(0);
  });

  it('includes a metadata comment header line', () => {
    const report = makeReport(ComplianceReportType.KYC_VERIFICATIONS, []);
    const csv = client.exportComplianceReportToCSV(report);
    const firstLine = csv.split('\n')[0];
    expect(firstLine).toMatch(/^# Compliance Report/);
    expect(firstLine).toContain(ComplianceReportType.KYC_VERIFICATIONS);
  });

  it('includes a column header row for KYC_VERIFICATIONS', () => {
    const report = makeReport(ComplianceReportType.KYC_VERIFICATIONS, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(csv).toContain('userAddress');
    expect(csv).toContain('adminAddress');
    expect(csv).toContain('verificationLevel');
    expect(csv).toContain('txHash');
  });

  it('includes a column header row for TRANSFER_ACTIVITY', () => {
    const report = makeReport(ComplianceReportType.TRANSFER_ACTIVITY, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(csv).toContain('fromAddress');
    expect(csv).toContain('toAddress');
    expect(csv).toContain('amount');
    expect(csv).toContain('complianceResult');
  });

  it('includes a column header row for BLACKLIST_CHANGES', () => {
    const report = makeReport(ComplianceReportType.BLACKLIST_CHANGES, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(csv).toContain('targetAddress');
    expect(csv).toContain('action');
    expect(csv).toContain('reason');
  });

  it('includes a column header row for SUSPICIOUS_ACTIVITY', () => {
    const report = makeReport(ComplianceReportType.SUSPICIOUS_ACTIVITY, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(csv).toContain('flagType');
    expect(csv).toContain('severity');
    expect(csv).toContain('description');
  });

  it('serializes a KYCVerificationRecord into the correct number of columns', () => {
    const kycRecord: KYCVerificationRecord = {
      userAddress: 'GUSER1',
      adminAddress: 'GADMIN1',
      previousStatus: null,
      newStatus: {
        isVerified: true,
        verificationLevel: VerificationLevel.BASIC,
        expiryDate: new Date('2027-01-01T00:00:00Z'),
        jurisdiction: 'US',
        isAccredited: false,
        riskScore: 3,
        amlFlags: [],
      },
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'abc123',
    };

    const report = makeReport(ComplianceReportType.KYC_VERIFICATIONS, [kycRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    const lines = csv.split('\n').filter((l) => l.trim().length > 0 && !l.startsWith('#'));
    // lines[0] = header, lines[1] = data row
    expect(lines.length).toBeGreaterThanOrEqual(2);

    // Header has 10 columns
    const headerCols = lines[0].split(',');
    expect(headerCols).toHaveLength(10);

    // Data row also has 10 columns
    const dataCols = lines[1].split(',');
    expect(dataCols).toHaveLength(10);
    expect(dataCols[0]).toBe('GUSER1');
    expect(dataCols[1]).toBe('GADMIN1');
    expect(dataCols[9]).toBe('abc123');
  });

  it('serializes a TransferActivityRecord into the correct number of columns', () => {
    const txRecord: TransferActivityRecord = {
      fromAddress: 'GSENDER',
      toAddress: 'GRECEIVER',
      amount: '1000',
      tokenAddress: 'GTOKEN',
      complianceResult: true,
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'def456',
    };

    const report = makeReport(ComplianceReportType.TRANSFER_ACTIVITY, [txRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    const lines = csv.split('\n').filter((l) => l.trim().length > 0 && !l.startsWith('#'));
    const dataCols = lines[1].split(',');
    expect(dataCols).toHaveLength(7);
    expect(dataCols[0]).toBe('GSENDER');
    expect(dataCols[6]).toBe('def456');
  });

  it('serializes a BlacklistChangeRecord into the correct number of columns', () => {
    const blRecord: BlacklistChangeRecord = {
      targetAddress: 'GTARGET',
      action: 'added',
      reason: 'sanctions screening',
      adminAddress: 'GADMIN',
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'ghi789',
    };

    const report = makeReport(ComplianceReportType.BLACKLIST_CHANGES, [blRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    const lines = csv.split('\n').filter((l) => l.trim().length > 0 && !l.startsWith('#'));
    const dataCols = lines[1].split(',');
    expect(dataCols).toHaveLength(6);
    expect(dataCols[1]).toBe('added');
  });

  it('serializes a SuspiciousActivityRecord into the correct number of columns', () => {
    const saRecord: SuspiciousActivityRecord = {
      userAddress: 'GUSER2',
      flagType: 'AML_FLAG',
      description: 'Large transfer to sanctioned country',
      severity: 5,
      reportedBy: 'GSYSTEM',
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'jkl000',
    };

    const report = makeReport(ComplianceReportType.SUSPICIOUS_ACTIVITY, [saRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    const lines = csv.split('\n').filter((l) => l.trim().length > 0 && !l.startsWith('#'));
    const dataCols = lines[1].split(',');
    expect(dataCols).toHaveLength(7);
    expect(dataCols[1]).toBe('AML_FLAG');
    expect(dataCols[2]).toBe('5');
  });

  it('escapes values that contain commas', () => {
    const blRecord: BlacklistChangeRecord = {
      targetAddress: 'GTARGET',
      action: 'added',
      reason: 'suspected fraud, AML hit',   // contains comma
      adminAddress: 'GADMIN',
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'mno111',
    };

    const report = makeReport(ComplianceReportType.BLACKLIST_CHANGES, [blRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    // The reason field should be double-quoted in the CSV output.
    expect(csv).toContain('"suspected fraud, AML hit"');
  });

  it('escapes values that contain double-quotes', () => {
    const saRecord: SuspiciousActivityRecord = {
      userAddress: 'GUSER3',
      flagType: 'MANUAL_FLAG',
      description: 'She said "this is suspicious"',
      severity: 2,
      reportedBy: 'GADMIN',
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: 'pqr222',
    };

    const report = makeReport(ComplianceReportType.SUSPICIOUS_ACTIVITY, [saRecord]);
    const csv = client.exportComplianceReportToCSV(report);
    // Double-quotes inside the field must be escaped as ""
    expect(csv).toContain('""this is suspicious""');
  });

  it('outputs multiple data rows for multiple records', () => {
    const records: TransferActivityRecord[] = Array.from({ length: 5 }, (_, i) => ({
      fromAddress: `GSENDER${i}`,
      toAddress: `GRECEIVER${i}`,
      amount: String(i * 100),
      tokenAddress: 'GTOKEN',
      complianceResult: true,
      timestamp: new Date('2025-02-01T12:00:00Z'),
      txHash: `hash${i}`,
    }));

    const report = makeReport(ComplianceReportType.TRANSFER_ACTIVITY, records);
    const csv = client.exportComplianceReportToCSV(report);
    const dataLines = csv
      .split('\n')
      .filter((l) => l.trim().length > 0 && !l.startsWith('#') && l.includes('GSENDER'));
    expect(dataLines).toHaveLength(5);
  });

  it('ends with a newline character', () => {
    const report = makeReport(ComplianceReportType.KYC_VERIFICATIONS, []);
    const csv = client.exportComplianceReportToCSV(report);
    expect(csv.endsWith('\n')).toBe(true);
  });
});
