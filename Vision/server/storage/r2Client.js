'use strict';

const env = require('../config/env');

let cachedClient = null;

function getR2Client() {
  if (!env.isR2Configured) {
    const err = new Error('Cloudflare R2 is not configured. Set S3_BUCKET, S3_ENDPOINT, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY.');
    err.status = 503;
    throw err;
  }
  if (!cachedClient) {
    const { S3Client } = require('@aws-sdk/client-s3');
    cachedClient = new S3Client({
      region: env.S3_REGION || 'auto',
      endpoint: env.S3_ENDPOINT,
      credentials: {
        accessKeyId: env.S3_ACCESS_KEY_ID,
        secretAccessKey: env.S3_SECRET_ACCESS_KEY,
      },
    });
  }
  return cachedClient;
}

async function checkR2Health() {
  if (!env.isR2Configured) {
    return { status: 'unconfigured', provider: env.STORAGE_PROVIDER, bucket: env.S3_BUCKET || null };
  }
  try {
    const { HeadBucketCommand } = require('@aws-sdk/client-s3');
    await getR2Client().send(new HeadBucketCommand({ Bucket: env.S3_BUCKET }));
    return { status: 'ok', provider: env.STORAGE_PROVIDER, bucket: env.S3_BUCKET };
  } catch (err) {
    return { status: 'error', provider: env.STORAGE_PROVIDER, bucket: env.S3_BUCKET, error: err.message };
  }
}

module.exports = { getR2Client, checkR2Health };
