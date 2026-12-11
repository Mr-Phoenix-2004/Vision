'use strict';

const express = require('express');
const { KEYS, metadataStore } = require('../storage/r2MetadataStore');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// Privacy-conscious analytics aggregated from R2 JSON monthly partitions
router.get('/summary', requireAuth, async (req, res, next) => {
  try {
    const userQrs = await metadataStore.findUserQRs(req.user.sub, { page: 1, pageSize: 100 });
    const qrs = userQrs.items || [];
    const currentMonth = new Date().toISOString().slice(0, 7);

    let totalScans = 0;
    let totalDownloads = 0;
    const devices = { mobile: 0, tablet: 0, desktop: 0, unknown: 0 };
    const dailyMap = {};
    const recentActivity = [];

    for (const qr of qrs) {
      const aRec = await metadataStore.getRecord(KEYS.scanAnalytics(qr.id, currentMonth));
      if (!aRec?.data) continue;
      const d = aRec.data;
      totalScans += d.totals?.scans || 0;
      totalDownloads += d.totals?.downloads || 0;
      for (const k of Object.keys(devices)) devices[k] += d.devices?.[k] || 0;
      for (const [day, count] of Object.entries(d.daily || {})) {
        dailyMap[day] = (dailyMap[day] || 0) + count;
      }
      for (const ev of (d.recent || []).slice(0, 5)) {
        recentActivity.push({ ...ev, qrId: qr.id, title: qr.title });
      }
    }

    recentActivity.sort((a, b) => (b.ts > a.ts ? 1 : -1));
    const topCodes = [...qrs]
      .sort((a, b) => (b.scanCount || 0) - (a.scanCount || 0))
      .slice(0, 5)
      .map((q) => ({ id: q.id, title: q.title, slug: q.slug, scanCount: q.scanCount || 0 }));

    res.json({
      month: currentMonth,
      totalQrCodes: qrs.length,
      totalScans,
      totalDownloads,
      devices,
      dailyTrend: Object.entries(dailyMap)
        .sort(([a], [b]) => (a > b ? 1 : -1))
        .map(([date, scans]) => ({ date, scans })),
      topCodes,
      recentActivity: recentActivity.slice(0, 20),
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
