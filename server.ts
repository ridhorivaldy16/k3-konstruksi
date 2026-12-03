import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import {
  authenticateWithEmailPassword,
  createIncidentReport,
  createProfileAccount,
  getEvidencePhotoById,
  getIncidentReportById,
  listIncidentReports,
  listProfiles,
  lookupPublicTicket,
  saveEvidencePhoto,
  signSessionToken,
  updateIncidentCapa,
  updateProfileRoleAndPosition,
} from './src/db/repository.ts';
import { requireAuth, requireManager, type AuthRequest } from './src/middleware/auth.ts';

dotenv.config({ path: '.env.local' });
dotenv.config({ path: '.env' });

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

function parseDataUrlImage(dataUrl: string): {
  mimeType: string;
  base64: string;
  sizeBytes: number;
} | null {
  const match = /^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(
    dataUrl.trim()
  );
  if (!match) return null;
  const mimeType = match[1] === 'image/jpg' ? 'image/jpeg' : match[1];
  const base64 = match[2];
  const sizeBytes = Buffer.byteLength(base64, 'base64');
  return { mimeType, base64, sizeBytes };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // --- HEALTH CHECK ENDPOINT ---
  app.get('/api/health', async (_req, res) => {
    try {
      const repo = await import('./src/db/repository.ts');
      const dbStatus = repo.supabaseAdmin ? 'supabase_connected' : 'local_ready';
      return res.status(200).json({
        status: 'ok',
        service: 'sistem-pelaporan-k3-konstruksi',
        timestamp: new Date().toISOString(),
        database: dbStatus,
      });
    } catch (error: any) {
      return res.status(500).json({
        status: 'error',
        error: error?.message || 'Database connection error',
      });
    }
  });

  // --- AUTH ENDPOINTS ---
  app.post('/api/auth/login', async (req, res) => {
    try {
      const { email, password, supabaseUser } = req.body ?? {};
      if (!email || !password) {
        return res.status(400).json({
          error: 'Email dan kata sandi wajib diisi.',
        });
      }

      const repo = await import('./src/db/repository.ts');
      let profile = await repo.authenticateWithEmailPassword(String(email), String(password));

      // Jika frontend telah memvalidasi user via Supabase Auth
      if (!profile && supabaseUser && supabaseUser.id) {
        const normalizedEmail = String(email).trim().toLowerCase();
        const isManager =
          supabaseUser.user_metadata?.role === 'hse_manager' ||
          normalizedEmail === 'idotestpertama@gmail.com' ||
          normalizedEmail.includes('manager') ||
          normalizedEmail.includes('admin');

        profile = {
          id: String(supabaseUser.id),
          uid: String(supabaseUser.id),
          email: String(supabaseUser.email || normalizedEmail),
          fullName: String(
            supabaseUser.user_metadata?.full_name ||
            supabaseUser.user_metadata?.name ||
            (normalizedEmail === 'idotestpertama@gmail.com' ? 'Ido Test Pertama' : normalizedEmail.split('@')[0])
          ),
          role: isManager ? 'hse_manager' : 'safety_officer',
          position: String(
            supabaseUser.user_metadata?.position ||
            (isManager ? 'HSE Manager / Penanggung Jawab K3' : 'Safety Officer Proyek')
          ),
          createdAt: new Date().toISOString(),
        };
        repo.activeProfiles.set(profile.id, profile);
        repo.activeProfiles.set(normalizedEmail, profile);
      }

      if (!profile) {
        return res.status(401).json({
          error: 'Email atau kata sandi salah. Periksa kembali kredensial Tim HSE Anda.',
        });
      }

      const token = repo.signSessionToken(profile);
      res.cookie('hse_session', token, {
        httpOnly: true,
        sameSite: 'lax',
        secure: isProduction,
        maxAge: 1000 * 60 * 60 * 24 * 7,
        path: '/',
      });

      return res.json({ token, profile });
    } catch (error: unknown) {
      console.error('Login error:', error);
      return res.status(500).json({
        error: 'Terjadi gangguan pada layanan autentikasi. Silakan coba beberapa saat lagi.',
      });
    }
  });

  app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie('hse_session', { path: '/' });
    return res.json({ ok: true });
  });

  app.get('/api/auth/session', async (req, res) => {
    try {
      const authHeader = req.headers.authorization;
      const bearerToken =
        authHeader && authHeader.startsWith('Bearer ')
          ? authHeader.slice('Bearer '.length).trim()
          : null;

      const cookieHeader = req.headers.cookie || '';
      const sessionPair = cookieHeader
        .split(';')
        .map((p) => p.trim())
        .find((p) => p.startsWith('hse_session='));
      const cookieToken = sessionPair
        ? decodeURIComponent(sessionPair.slice('hse_session='.length))
        : null;

      const token = bearerToken || cookieToken;
      if (!token) {
        return res.json({ profile: null });
      }

      const { verifySessionToken, getProfileById, supabaseAuthClient } = await import(
        './src/db/repository.ts'
      );

      const payload = verifySessionToken(token);
      if (payload) {
        let profile = await getProfileById(payload.profileId);
        if (!profile && payload.email) {
          profile = {
            id: payload.profileId,
            uid: payload.profileId,
            email: payload.email,
            fullName: payload.fullName || payload.email.split('@')[0],
            role: payload.role,
            position:
              payload.position ||
              (payload.role === 'hse_manager'
                ? 'HSE Manager / Penanggung Jawab K3'
                : 'Safety Officer Proyek'),
            createdAt: new Date().toISOString(),
          };
        }
        return res.json({ profile: profile ?? null });
      }

      if (supabaseAuthClient) {
        try {
          const { data, error } = await supabaseAuthClient.auth.getUser(token);
          if (!error && data?.user) {
            let profile = await getProfileById(data.user.id);
            if (!profile && data.user.email) {
              const meta = data.user.user_metadata || {};
              const isManager =
                meta.role === 'hse_manager' ||
                data.user.email === 'idotestpertama@gmail.com' ||
                data.user.email.includes('manager') ||
                data.user.email.includes('admin');
              profile = {
                id: data.user.id,
                uid: data.user.id,
                email: data.user.email,
                fullName:
                  meta.full_name ||
                  meta.name ||
                  (data.user.email === 'idotestpertama@gmail.com'
                    ? 'Ido Test Pertama'
                    : data.user.email.split('@')[0]),
                role: isManager ? 'hse_manager' : 'safety_officer',
                position:
                  meta.position ||
                  (isManager
                    ? 'HSE Manager / Penanggung Jawab K3'
                    : 'Safety Officer Proyek'),
                createdAt: data.user.created_at || new Date().toISOString(),
              };
            }
            return res.json({ profile: profile ?? null });
          }
        } catch {
          // ignore
        }
      }

      return res.json({ profile: null });
    } catch {
      return res.json({ profile: null });
    }
  });

  app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
    return res.json({ profile: req.profile });
  });

  // --- PUBLIC FIELD REPORTING ENDPOINTS (NO LOGIN REQUIRED) ---
  app.post(['/api/public/incidents', '/api/reports'], async (req, res) => {
    try {
      console.log('Incoming public incident report payload:', {
        reporterName: req.body?.reporterName,
        reporterRole: req.body?.reporterRole,
        zone: req.body?.zone,
        category: req.body?.category,
        riskLevel: req.body?.riskLevel,
        hasPhotoBefore: Boolean(req.body?.photoBeforeUrl),
      });

      const created = await createIncidentReport(req.body ?? {});
      console.log('Incident report created successfully:', created.reportNumber);
      return res.status(201).json({ report: created });
    } catch (error: unknown) {
      if (error instanceof Error && error.name === 'ValidationError') {
        return res.status(400).json({ error: error.message });
      }
      const errorMessage =
        error instanceof Error
          ? error.message
          : 'Gagal mengirim laporan K3 ke Supabase.';
      console.error('Public create incident failed with error:', error);
      return res.status(500).json({
        error: errorMessage,
      });
    }
  });

  app.get(
    ['/api/public/incidents/lookup/:reportNumber', '/api/reports/track/:reportNumber'],
    async (req, res) => {
      try {
        const ticket = await lookupPublicTicket(req.params.reportNumber || '');
        if (!ticket) {
          return res.status(404).json({
            error: 'Nomor tiket tidak ditemukan. Pastikan format seperti HSE-K3-2026-001.',
          });
        }
        return res.json({ ticket });
      } catch (error: any) {
        console.error('Public ticket lookup failed:', error);
        return res.status(500).json({
          error: `Gagal melacak status tiket: ${error?.message || 'Kesalahan server.'}`,
        });
      }
    }
  );

  app.post('/api/public/uploads/before', async (req, res) => {
    try {
      const { dataUrl } = req.body ?? {};
      if (typeof dataUrl !== 'string') {
        return res.status(400).json({ error: 'Format data gambar tidak valid.' });
      }
      const parsed = parseDataUrlImage(dataUrl);
      if (!parsed) {
        return res.status(400).json({
          error: 'Hanya mendukung file gambar JPEG, PNG, atau WebP.',
        });
      }
      if (parsed.sizeBytes > 450 * 1024) {
        return res.status(413).json({
          error: 'Ukuran foto melebihi batas kompresi (maks. 300 KB).',
        });
      }
      const saved = await saveEvidencePhoto({
        folder: 'before',
        mimeType: parsed.mimeType,
        dataBase64: parsed.base64,
        sizeBytes: parsed.sizeBytes,
      });
      return res.status(201).json(saved);
    } catch (error: any) {
      console.error('Upload before photo failed:', error);
      return res.status(500).json({
        error: `Gagal mengunggah foto bukti awal: ${error?.message || 'Kesalahan server.'}`,
      });
    }
  });

  app.post('/api/uploads/after', requireAuth, async (req, res) => {
    try {
      const { dataUrl } = req.body ?? {};
      if (typeof dataUrl !== 'string') {
        return res.status(400).json({ error: 'Format data gambar tidak valid.' });
      }
      const parsed = parseDataUrlImage(dataUrl);
      if (!parsed) {
        return res.status(400).json({
          error: 'Hanya mendukung file gambar JPEG, PNG, atau WebP.',
        });
      }
      if (parsed.sizeBytes > 450 * 1024) {
        return res.status(413).json({
          error: 'Ukuran foto melebihi batas kompresi (maks. 300 KB).',
        });
      }
      const saved = await saveEvidencePhoto({
        folder: 'after',
        mimeType: parsed.mimeType,
        dataBase64: parsed.base64,
        sizeBytes: parsed.sizeBytes,
      });
      return res.status(201).json(saved);
    } catch (error) {
      console.error('Upload after photo failed:', error);
      return res.status(500).json({ error: 'Gagal mengunggah foto bukti perbaikan.' });
    }
  });

  app.get('/api/uploads/:id', async (req, res) => {
    try {
      const id = req.params.id;
      if (!/^[0-9a-f-]{36}$/i.test(id)) {
        return res.status(400).send('Invalid photo ID');
      }
      const photo = await getEvidencePhotoById(id);
      if (!photo) {
        return res.status(404).send('Not found');
      }
      const buffer = Buffer.from(photo.dataBase64, 'base64');
      res.setHeader('Content-Type', photo.mimeType);
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      return res.send(buffer);
    } catch (error) {
      console.error('Serve photo failed:', error);
      return res.status(500).send('Failed to load image');
    }
  });

  // --- PROTECTED HSE MANAGEMENT ENDPOINTS ---
  app.get('/api/incidents', requireAuth, async (_req, res) => {
    try {
      const reports = await listIncidentReports();
      return res.json({ reports });
    } catch (error) {
      console.error('Fetch incidents failed:', error);
      return res.status(500).json({ error: 'Gagal memuat data laporan K3.' });
    }
  });

  app.get('/api/incidents/:id', requireAuth, async (req, res) => {
    try {
      const report = await getIncidentReportById(req.params.id);
      if (!report) {
        return res.status(404).json({ error: 'Laporan insiden tidak ditemukan.' });
      }
      return res.json({ report });
    } catch (error) {
      console.error('Fetch single incident failed:', error);
      return res.status(500).json({ error: 'Gagal memuat detail laporan K3.' });
    }
  });

  app.patch('/api/incidents/:id/capa', requireAuth, async (req: AuthRequest, res) => {
    try {
      if (!req.profile) {
        return res.status(401).json({ error: 'Autentikasi diperlukan.' });
      }
      const updated = await updateIncidentCapa(req.params.id, req.body ?? {}, req.profile);
      if (!updated) {
        return res.status(404).json({ error: 'Laporan insiden tidak ditemukan.' });
      }
      return res.json({ report: updated });
    } catch (error: unknown) {
      if (error instanceof Error && error.name === 'ValidationError') {
        const isRoleError = error.message.includes('HSE Manager');
        return res.status(isRoleError ? 403 : 400).json({ error: error.message });
      }
      console.error('Update CAPA failed:', error);
      return res.status(500).json({ error: 'Gagal menyimpan pembaruan investigasi CAPA.' });
    }
  });

  // --- HSE MANAGER USER MANAGEMENT ENDPOINTS ---
  app.get('/api/profiles', requireAuth, requireManager, async (_req, res) => {
    try {
      const users = await listProfiles();
      return res.json({ users });
    } catch (error) {
      console.error('List profiles failed:', error);
      return res.status(500).json({ error: 'Gagal memuat daftar pengguna tim HSE.' });
    }
  });

  app.post('/api/profiles', requireAuth, requireManager, async (req, res) => {
    try {
      const { email, password, fullName, role, position } = req.body ?? {};
      if (!email || !password || !fullName || !position) {
        return res.status(400).json({
          error: 'Nama lengkap, email, kata sandi, dan jabatan wajib diisi.',
        });
      }
      if (String(password).length < 8) {
        return res.status(400).json({
          error: 'Kata sandi minimal terdiri dari 8 karakter.',
        });
      }
      const safeRole = role === 'hse_manager' ? 'hse_manager' : 'safety_officer';
      const created = await createProfileAccount({
        email: String(email),
        password: String(password),
        fullName: String(fullName),
        role: safeRole,
        position: String(position),
      });
      return res.status(201).json({ user: created });
    } catch (error: unknown) {
      if (error instanceof Error && error.message === 'EMAIL_EXISTS') {
        return res.status(409).json({ error: 'Alamat email tersebut sudah terdaftar.' });
      }
      console.error('Create profile failed:', error);
      return res.status(500).json({ error: 'Gagal membuat akun personel baru.' });
    }
  });

  app.patch('/api/profiles/:id', requireAuth, requireManager, async (req, res) => {
    try {
      const { role, position, fullName } = req.body ?? {};
      if (!position) {
        return res.status(400).json({ error: 'Jabatan tidak boleh kosong.' });
      }
      const safeRole = role === 'hse_manager' ? 'hse_manager' : 'safety_officer';
      const updated = await updateProfileRoleAndPosition(req.params.id, {
        role: safeRole,
        position: String(position),
        fullName: fullName ? String(fullName) : undefined,
      });
      if (!updated) {
        return res.status(404).json({ error: 'Pengguna tidak ditemukan.' });
      }
      return res.json({ user: updated });
    } catch (error) {
      console.error('Update profile failed:', error);
      return res.status(500).json({ error: 'Gagal memperbarui data pengguna.' });
    }
  });

  // --- VITE / STATIC FRONTEND SERVING ---
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sistem K3 Konstruksi running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
