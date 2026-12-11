'use strict';

const env = require('../config/env');
const { getR2Client } = require('./r2Client');

/**
 * VISION 2.0 Cloudflare R2 JSON Metadata Storage Engine
 * Replaces MongoDB completely with structured JSON objects under vision-data/
 *
 * Key Layout:
 *   vision-data/users/<GOOGLE_SUB>/profile.json
 *   vision-data/users/<GOOGLE_SUB>/qr-index.json
 *   vision-data/users/<GOOGLE_SUB>/collections.json
 *   vision-data/qr-records/<QR_ID>.json
 *   vision-data/slug-index/<SLUG>.json
 *   vision-data/content-records/<CONTENT_ID>.json
 *   vision-data/access-policies/<QR_ID>.json
 *   vision-data/scan-analytics/<QR_ID>/<YYYY-MM>.json
 */

const KEYS = {
  userProfile: (sub) => `vision-data/users/${sub}/profile.json`,
  userQrIndex: (sub) => `vision-data/users/${sub}/qr-index.json`,
  userCollections: (sub) => `vision-data/users/${sub}/collections.json`,
  qrRecord: (qrId) => `vision-data/qr-records/${qrId}.json`,
  slugIndex: (slug) => `vision-data/slug-index/${slug}.json`,
  contentRecord: (contentId) => `vision-data/content-records/${contentId}.json`,
  accessPolicy: (qrId) => `vision-data/access-policies/${qrId}.json`,
  scanAnalytics: (qrId, ym) => `vision-data/scan-analytics/${qrId}/${ym}.json`,
  uploadedFile: (contentId, safeName) => `vision-data/uploaded-files/${contentId}/${safeName}`,
};

async function streamToString(body) {
  if (typeof body === 'string') return body;
  if (Buffer.isBuffer(body)) return body.toString('utf8');
  if (body && typeof body.transformToString === 'function') return body.transformToString('utf-8');
  const chunks = [];
  for await (const chunk of body) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

function isNotFoundError(err) {
  const code = err && (err.name || err.Code || err.$metadata?.httpStatusCode);
  return code === 'NoSuchKey' || code === 'NotFound' || code === 404;
}

function isPreconditionError(err) {
  const code = err && (err.name || err.Code || err.$metadata?.httpStatusCode);
  return code === 'PreconditionFailed' || code === 412;
}

class R2MetadataStore {
  constructor(customAdapter = null) {
    this._adapter = customAdapter;
  }

  _send(commandName, params) {
    if (this._adapter) return this._adapter.send(commandName, params);
    const s3 = require('@aws-sdk/client-s3');
    const CommandCtor = s3[commandName];
    return getR2Client().send(new CommandCtor({ Bucket: env.S3_BUCKET, ...params }));
  }

  async createRecord(key, data, { overwrite = false } = {}) {
    const params = {
      Key: key,
      Body: JSON.stringify(data, null, 2),
      ContentType: 'application/json; charset=utf-8',
    };
    if (!overwrite) params.IfNoneMatch = '*';
    const res = await this._send('PutObjectCommand', params);
    return { key, data, etag: res?.ETag || null };
  }

  async getRecord(key) {
    try {
      const res = await this._send('GetObjectCommand', { Key: key });
      const raw = await streamToString(res.Body);
      return { key, data: JSON.parse(raw), etag: res.ETag || null };
    } catch (err) {
      if (isNotFoundError(err)) return null;
      throw err;
    }
  }

  /**
   * Concurrency-safe conditional update using ETag (IfMatch) with retry backoff.
   */
  async updateRecord(key, updaterFn, { maxRetries = 5, createIfMissing = false, defaultValue = null } = {}) {
    for (let attempt = 0; attempt < maxRetries; attempt++) {
      const existing = await this.getRecord(key);
      if (!existing && !createIfMissing) return null;

      const currentData = existing ? existing.data : typeof defaultValue === 'function' ? defaultValue() : defaultValue;
      const nextData = await updaterFn(currentData);
      const putParams = {
        Key: key,
        Body: JSON.stringify(nextData, null, 2),
        ContentType: 'application/json; charset=utf-8',
      };
      if (existing && existing.etag) {
        putParams.IfMatch = existing.etag;
      } else if (!existing) {
        putParams.IfNoneMatch = '*';
      }

      try {
        const res = await this._send('PutObjectCommand', putParams);
        return { key, data: nextData, etag: res?.ETag || null };
      } catch (err) {
        if (isPreconditionError(err) && attempt < maxRetries - 1) {
          await new Promise((r) => setTimeout(r, 40 * (attempt + 1)));
          continue;
        }
        throw err;
      }
    }
    const err = new Error(`Concurrent write conflict on ${key} after ${maxRetries} retries.`);
    err.status = 409;
    throw err;
  }

  async deleteRecord(key) {
    try {
      await this._send('DeleteObjectCommand', { Key: key });
      return true;
    } catch (err) {
      if (isNotFoundError(err)) return false;
      throw err;
    }
  }

  async listRecords(prefix, { continuationToken = undefined, maxKeys = 50 } = {}) {
    const res = await this._send('ListObjectsV2Command', {
      Prefix: prefix,
      ContinuationToken: continuationToken,
      MaxKeys: Math.min(100, Math.max(1, maxKeys)),
    });
    return {
      keys: (res.Contents || []).map((c) => c.Key),
      isTruncated: Boolean(res.IsTruncated),
      nextContinuationToken: res.NextContinuationToken || null,
    };
  }

  async getQRBySlug(slug) {
    const slugRec = await this.getRecord(KEYS.slugIndex(slug));
    if (!slugRec || !slugRec.data?.qrId) return null;
    const qrRec = await this.getRecord(KEYS.qrRecord(slugRec.data.qrId));
    return qrRec ? qrRec.data : null;
  }

  async updateQRIndex(googleSub, qrSummary, { remove = false } = {}) {
    return this.updateRecord(
      KEYS.userQrIndex(googleSub),
      (indexDoc) => {
        const list = Array.isArray(indexDoc?.items) ? [...indexDoc.items] : [];
        const filtered = list.filter((item) => item.id !== qrSummary.id);
        if (!remove) filtered.unshift(qrSummary);
        return {
          ownerGoogleId: googleSub,
          updatedAt: new Date().toISOString(),
          items: filtered,
        };
      },
      { createIfMissing: true, defaultValue: () => ({ ownerGoogleId: googleSub, items: [] }) }
    );
  }

  async findUserQRs(googleSub, { q = '', type = 'all', status = 'all', folder = 'all', sort = 'recent', page = 1, pageSize = 24 } = {}) {
    const rec = await this.getRecord(KEYS.userQrIndex(googleSub));
    let items = Array.isArray(rec?.data?.items) ? [...rec.data.items] : [];

    const now = Date.now();
    if (q) {
      const needle = String(q).toLowerCase();
      items = items.filter((i) => i.title.toLowerCase().includes(needle) || i.slug.toLowerCase().includes(needle));
    }
    if (type && type !== 'all') items = items.filter((i) => i.contentType === type);
    if (folder && folder !== 'all') items = items.filter((i) => i.folder === folder);
    if (status && status !== 'all') {
      items = items.filter((i) => {
        const isExpired = i.expiresAt && new Date(i.expiresAt).getTime() < now;
        const eff = i.status === 'disabled' ? 'disabled' : isExpired ? 'expired' : i.status;
        return eff === status;
      });
    }
    if (sort === 'scans') items.sort((a, b) => (b.scanCount || 0) - (a.scanCount || 0));
    else items.sort((a, b) => (b.createdAt > a.createdAt ? 1 : -1));

    const total = items.length;
    const p = Math.max(1, Number(page) || 1);
    const ps = Math.min(100, Math.max(1, Number(pageSize) || 24));
    const paged = items.slice((p - 1) * ps, p * ps);
    return { items: paged, total, page: p, pageSize: ps, totalPages: Math.max(1, Math.ceil(total / ps)) };
  }

  /**
   * Partitioned monthly analytics record in R2 (avoids per-scan object explosion).
   */
  async recordScanEvent(qrId, { eventType = 'scan', deviceCategory = 'unknown', referrer = '' } = {}) {
    const now = new Date();
    const ym = now.toISOString().slice(0, 7); // YYYY-MM
    const day = now.toISOString().slice(0, 10);
    const key = KEYS.scanAnalytics(qrId, ym);

    return this.updateRecord(
      key,
      (doc) => {
        const base = doc || {
          qrId,
          month: ym,
          totals: { scans: 0, downloads: 0 },
          devices: { mobile: 0, tablet: 0, desktop: 0, unknown: 0 },
          daily: {},
          recent: [],
        };
        if (eventType === 'download') base.totals.downloads += 1;
        else {
          base.totals.scans += 1;
          base.devices[deviceCategory] = (base.devices[deviceCategory] || 0) + 1;
          base.daily[day] = (base.daily[day] || 0) + 1;
        }
        base.recent.unshift({
          type: eventType,
          device: deviceCategory,
          referrer: String(referrer || '').slice(0, 180),
          ts: now.toISOString(),
        });
        if (base.recent.length > 200) base.recent = base.recent.slice(0, 200);
        base.updatedAt = now.toISOString();
        return base;
      },
      { createIfMissing: true, defaultValue: null }
    );
  }
}

module.exports = {
  KEYS,
  R2MetadataStore,
  metadataStore: new R2MetadataStore(),
};
