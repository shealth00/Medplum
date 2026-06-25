// SPDX-FileCopyrightText: Copyright Orangebot, Inc. and Medplum contributors
// SPDX-License-Identifier: Apache-2.0
import {
  allOk,
  badRequest,
  concatUrls,
  ContentType,
  isString,
  normalizeErrorString,
  OperationOutcomeError,
} from '@medplum/core';
import type { FhirRequest, FhirResponse } from '@medplum/fhir-router';
import type { Bundle, Patient, Resource } from '@medplum/fhirtypes';
import bcrypt from 'bcrypt';
import type { Request, Response } from 'express';
import { Router } from 'express';
import { base64url, compactDecrypt, CompactEncrypt } from 'jose';
import { randomBytes, randomUUID } from 'node:crypto';
import QRCode from 'qrcode';
import { getConfig } from '../../config/loader';
import { getAuthenticatedContext } from '../../context';
import { makeOperationDefinition } from './definitions';
import { getPatientEverything } from './patienteverything';
import { buildOutputParameters, parseInputParameters } from './utils/parameters';

const SHL_CONTENT_TYPE_FHIR_JSON = 'application/fhir+json';
const SHL_CONTENT_TYPE_JOSE = 'application/jose';
const SHL_PASSCODE_BCRYPT_ROUNDS = 10;

type SmartHealthLinkMode = 'manifest' | 'direct';

interface GenerateSmartHealthLinkParams {
  mode?: SmartHealthLinkMode;
  _type?: string;
  exp?: number;
  label?: string;
  passcode?: string;
  includeQrCode?: boolean;
}

interface ResolveSmartHealthLinkParams {
  shlink?: string;
  recipient?: string;
  passcode?: string;
}

interface SmartHealthLinkPayload {
  url: string;
  key: string;
  exp?: number;
  flag?: string;
  label?: string;
  v: 1;
}

interface SmartHealthLinkRecord {
  id: string;
  mode: SmartHealthLinkMode;
  projectId: string;
  patientReference: string;
  payload: SmartHealthLinkPayload;
  passcodeHash?: string;
  manifestFiles?: SmartHealthLinkManifestFile[];
  directFile?: SmartHealthLinkDirectFile;
  accessLog?: SmartHealthLinkAccessLogEntry[];
}

interface SmartHealthLinkManifestFile {
  contentType: typeof SHL_CONTENT_TYPE_FHIR_JSON;
  embedded: string;
  lastUpdated: string;
}

interface SmartHealthLinkDirectFile {
  contentType: typeof SHL_CONTENT_TYPE_FHIR_JSON;
  encrypted: string;
  lastUpdated: string;
}

interface SmartHealthLinkAccessLogEntry {
  timestamp: string;
  recipient: string;
}

const smartHealthLinkRecords = new Map<string, SmartHealthLinkRecord>();

export const smartHealthLinkRouter = Router();
smartHealthLinkRouter.post('/:id/manifest', smartHealthLinkManifestHandler);
smartHealthLinkRouter.get('/:id/payload', smartHealthLinkPayloadHandler);

export const generateSmartHealthLinkOperation = makeOperationDefinition(
  { scope: 'instance', resource: 'Patient' },
  {
    name: 'GenerateSmartHealthLink',
    code: 'generate-smart-health-link',
    affectsState: true,
    parameter: [
      { use: 'in', name: 'mode', type: 'string', min: 0, max: '1' },
      { use: 'in', name: '_type', type: 'string', min: 0, max: '1' },
      { use: 'in', name: 'exp', type: 'integer', min: 0, max: '1' },
      { use: 'in', name: 'label', type: 'string', min: 0, max: '1' },
      { use: 'in', name: 'passcode', type: 'string', min: 0, max: '1' },
      { use: 'in', name: 'includeQrCode', type: 'boolean', min: 0, max: '1' },
      { use: 'out', name: 'shlink', type: 'string', min: 1, max: '1' },
      { use: 'out', name: 'url', type: 'string', min: 1, max: '1' },
      { use: 'out', name: 'manifestUrl', type: 'string', min: 0, max: '1' },
      { use: 'out', name: 'qrCodeDataUrl', type: 'string', min: 0, max: '1' },
      { use: 'out', name: 'id', type: 'id', min: 1, max: '1' },
    ],
  }
);

export const resolveSmartHealthLinkOperation = makeOperationDefinition(
  { scope: 'system' },
  {
    name: 'ResolveSmartHealthLink',
    code: 'resolve-smart-health-link',
    affectsState: false,
    parameter: [
      { use: 'in', name: 'shlink', type: 'string', min: 1, max: '1' },
      { use: 'in', name: 'recipient', type: 'string', min: 0, max: '1' },
      { use: 'in', name: 'passcode', type: 'string', min: 0, max: '1' },
      { use: 'out', name: 'valid', type: 'boolean', min: 1, max: '1' },
      { use: 'out', name: 'manifest', type: 'string', min: 0, max: '1' },
      { use: 'out', name: 'fhirResources', type: 'string', min: 0, max: '1' },
      { use: 'out', name: 'error', type: 'string', min: 0, max: '1' },
    ],
  }
);

export async function generateSmartHealthLinkHandler(req: FhirRequest): Promise<FhirResponse> {
  const ctx = getAuthenticatedContext();
  const patient = await ctx.repo.readResource<Patient>('Patient', req.params.id);
  const params = parseInputParameters<GenerateSmartHealthLinkParams>(generateSmartHealthLinkOperation, req);
  const mode = params.mode ?? 'manifest';
  if (mode !== 'manifest' && mode !== 'direct') {
    throw new OperationOutcomeError(badRequest('Expected mode to be manifest or direct'));
  }
  if (mode === 'direct') {
    if (params.exp === undefined) {
      throw new OperationOutcomeError(badRequest('Expected exp for direct SMART Health Link'));
    }
    if (params.passcode) {
      throw new OperationOutcomeError(badRequest('Passcode is not supported for direct SMART Health Links'));
    }
  }
  const bundle = await getPatientEverything(ctx.repo, patient, {
    _count: 1000,
    _type: params._type
      ?.split(',')
      .map((s) => s.trim() as Resource['resourceType'])
      .filter(Boolean),
  });
  const key = base64url.encode(randomBytes(32));
  const id = randomUUID();
  const url = concatUrls(getConfig().baseUrl, `/shl/${id}/${mode === 'direct' ? 'payload' : 'manifest'}`);
  let flag: string | undefined;
  if (mode === 'direct') {
    flag = 'U';
  } else if (params.passcode) {
    flag = 'P';
  }
  const payload: SmartHealthLinkPayload = {
    url,
    key,
    exp: params.exp,
    flag,
    label: params.label,
    v: 1,
  };
  const shlBundle: Bundle = mode === 'direct' ? { ...bundle, type: 'collection' } : bundle;
  const encryptedBundle = await encryptSmartHealthLinkFile(shlBundle, key);
  const record: SmartHealthLinkRecord = {
    id,
    mode,
    projectId: ctx.project.id,
    patientReference: `Patient/${patient.id}`,
    payload,
    passcodeHash: params.passcode ? await hashPasscode(params.passcode) : undefined,
  };
  if (mode === 'direct') {
    record.directFile = {
      contentType: SHL_CONTENT_TYPE_FHIR_JSON,
      encrypted: encryptedBundle,
      lastUpdated: new Date().toISOString(),
    };
  } else {
    record.manifestFiles = [
      {
        contentType: SHL_CONTENT_TYPE_FHIR_JSON,
        embedded: encryptedBundle,
        lastUpdated: new Date().toISOString(),
      },
    ];
  }
  smartHealthLinkRecords.set(id, record);
  const shlink = encodeSmartHealthLink(payload);
  const qrCodeDataUrl = params.includeQrCode ? await QRCode.toDataURL(shlink) : undefined;
  return [
    allOk,
    buildOutputParameters(generateSmartHealthLinkOperation, {
      shlink,
      url,
      manifestUrl: mode === 'manifest' ? url : undefined,
      qrCodeDataUrl,
      id,
    }),
  ];
}

export async function resolveSmartHealthLinkHandler(req: FhirRequest): Promise<FhirResponse> {
  try {
    const params = parseInputParameters<ResolveSmartHealthLinkParams>(resolveSmartHealthLinkOperation, req);
    if (!isString(params.shlink)) {
      throw new Error('Expected shlink to be a string');
    }
    const result = await resolveGeneratedSmartHealthLink(params.shlink, params.recipient, params.passcode);
    return [
      allOk,
      buildOutputParameters(resolveSmartHealthLinkOperation, {
        valid: true,
        manifest: JSON.stringify(result.manifest),
        fhirResources: JSON.stringify(result.fhirResources),
      }),
    ];
  } catch (err) {
    return [
      allOk,
      buildOutputParameters(resolveSmartHealthLinkOperation, { valid: false, error: normalizeErrorString(err) }),
    ];
  }
}

export async function smartHealthLinkManifestHandler(req: Request, res: Response): Promise<void> {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const record = smartHealthLinkRecords.get(id);
  if (!record) {
    res.status(404).json({ error: 'SMART Health Link not found' });
    return;
  }
  if (record.mode !== 'manifest') {
    res.status(404).json({ error: 'SMART Health Link not found' });
    return;
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : undefined;
  const outcome = await validateSmartHealthLinkRecord(record, passcode);
  if (outcome) {
    res.status(400).json({ error: outcome });
    return;
  }
  const recipient = typeof req.body?.recipient === 'string' ? req.body.recipient : undefined;
  logSmartHealthLinkAccess(record, recipient);
  res.status(200).contentType(ContentType.JSON).json(buildSmartHealthLinkManifest(record));
}

export async function smartHealthLinkPayloadHandler(req: Request, res: Response): Promise<void> {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const record = smartHealthLinkRecords.get(id);
  if (record?.mode !== 'direct' || !record.directFile) {
    res.status(404).json({ error: 'SMART Health Link not found' });
    return;
  }
  const recipient = Array.isArray(req.query.recipient) ? req.query.recipient[0] : req.query.recipient;
  if (!isString(recipient) || !recipient) {
    res.status(400).json({ error: 'Expected recipient query parameter' });
    return;
  }
  const outcome = await validateSmartHealthLinkRecord(record);
  if (outcome) {
    res.status(400).json({ error: outcome });
    return;
  }
  logSmartHealthLinkAccess(record, recipient);
  res.status(200).contentType(SHL_CONTENT_TYPE_JOSE).send(record.directFile.encrypted);
}

async function resolveGeneratedSmartHealthLink(
  shlink: string,
  recipient?: string,
  passcode?: string
): Promise<{ manifest: object; fhirResources: Resource[] }> {
  const payload = parseSmartHealthLink(shlink);
  const id = getSmartHealthLinkId(payload.url);
  const record = id ? smartHealthLinkRecords.get(id) : undefined;
  if (!record) {
    throw new Error('Only Medplum-generated SMART Health Links are supported by this prototype');
  }
  const outcome = await validateSmartHealthLinkRecord(record, passcode);
  if (outcome) {
    throw new Error(outcome);
  }
  if (record.mode === 'direct' && !recipient) {
    throw new Error('Expected recipient query parameter');
  }
  const fhirResources: Resource[] = [];
  if (record.mode === 'direct') {
    if (!record.directFile) {
      throw new Error('SMART Health Link payload not found');
    }
    logSmartHealthLinkAccess(record, recipient);
    const { contentType, plaintext } = await decryptSmartHealthLinkFile(record.directFile.encrypted, payload.key);
    if (contentType === SHL_CONTENT_TYPE_FHIR_JSON) {
      fhirResources.push(JSON.parse(plaintext) as Resource);
    }
    return { manifest: {}, fhirResources };
  }
  const manifest = buildSmartHealthLinkManifest(record);
  for (const file of record.manifestFiles ?? []) {
    const { contentType, plaintext } = await decryptSmartHealthLinkFile(file.embedded, payload.key);
    if (contentType === SHL_CONTENT_TYPE_FHIR_JSON) {
      fhirResources.push(JSON.parse(plaintext) as Resource);
    }
  }
  return { manifest, fhirResources };
}

async function encryptSmartHealthLinkFile(bundle: Bundle, key: string): Promise<string> {
  const plaintext = Buffer.from(JSON.stringify(bundle));
  return new CompactEncrypt(plaintext)
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', cty: SHL_CONTENT_TYPE_FHIR_JSON })
    .encrypt(base64url.decode(key));
}

async function decryptSmartHealthLinkFile(
  jwe: string,
  key: string
): Promise<{ contentType: string | undefined; plaintext: string }> {
  const { plaintext, protectedHeader } = await compactDecrypt(jwe, base64url.decode(key));
  return { contentType: protectedHeader.cty, plaintext: Buffer.from(plaintext).toString('utf8') };
}

function buildSmartHealthLinkManifest(record: SmartHealthLinkRecord): object {
  return {
    status: 'finalized',
    files: record.manifestFiles ?? [],
  };
}

async function validateSmartHealthLinkRecord(
  record: SmartHealthLinkRecord,
  passcode?: string
): Promise<string | undefined> {
  const now = Math.floor(Date.now() / 1000);
  if (record.payload.exp !== undefined && record.payload.exp <= now) {
    return 'SMART Health Link has expired';
  }
  if (record.payload.flag?.includes('P')) {
    if (!passcode || !record.passcodeHash || !(await bcrypt.compare(passcode, record.passcodeHash))) {
      return 'Invalid SMART Health Link passcode';
    }
  }
  return undefined;
}

function encodeSmartHealthLink(payload: SmartHealthLinkPayload): string {
  return `shlink:/${base64url.encode(Buffer.from(JSON.stringify(payload)))}`;
}

function parseSmartHealthLink(input: string): SmartHealthLinkPayload {
  const fragmentIndex = input.indexOf('#shlink:/');
  const raw = fragmentIndex === -1 ? input : input.substring(fragmentIndex + 1);
  if (!raw.startsWith('shlink:/')) {
    throw new Error('Invalid SMART Health Link URI');
  }
  const payload = JSON.parse(Buffer.from(base64url.decode(raw.substring('shlink:/'.length))).toString('utf8'));
  if (payload?.v !== 1 || typeof payload.url !== 'string' || typeof payload.key !== 'string') {
    throw new Error('Invalid SMART Health Link payload');
  }
  return payload as SmartHealthLinkPayload;
}

function getSmartHealthLinkId(manifestUrl: string): string | undefined {
  const match = /\/shl\/([^/]+)\/(?:manifest|payload)$/.exec(manifestUrl);
  return match?.[1];
}

function logSmartHealthLinkAccess(record: SmartHealthLinkRecord, recipient: string | undefined): void {
  if (!recipient) {
    return;
  }
  record.accessLog ??= [];
  record.accessLog.push({ timestamp: new Date().toISOString(), recipient });
}

function hashPasscode(passcode: string): Promise<string> {
  return bcrypt.hash(passcode, SHL_PASSCODE_BCRYPT_ROUNDS);
}
