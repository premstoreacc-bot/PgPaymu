const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const qrcode = require('qrcode');
const path = require('path');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const axios = require('axios');
const bcrypt = require('bcryptjs');
const { OAuth2Client } = require('google-auth-library');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// Melayani file statis dari folder public (HTML, CSS, JS gabungan)
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// 1. KONEKSI MONGODB 
// ==========================================
let isConnected = false;
const connectDB = async () => {
    if (isConnected) return;
    try {
        const db = await mongoose.connect(process.env.MONGODB_URI, { 
            useNewUrlParser: true, useUnifiedTopology: true 
        });
        isConnected = db.connections[0].readyState;
        console.log("✅ MongoDB Terhubung");
    } catch (error) {
        console.error("❌ MongoDB Connection Error:", error);
    }
};

// ==========================================
// 2. SCHEMA DATABASE
// ==========================================
const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    balance: { type: Number, default: 0 },
    role: { type: String, default: 'member' }, // 'member' atau 'admin'
    apiKey: { type: String, unique: true, sparse: true }, // Kunci rahasia API
    
    // Waktu Terdaftar (Tanggal, Bulan, Tahun, Jam, Menit, Detik)
    createdAt: { type: Date, default: Date.now },

    // Tempat penyimpanan rekening e-Wallet & Bank (Maksimal 4 akun)
    accounts: {
        type: [{
            id: { type: String },
            bank: { type: String, required: true },
            logoSlug: { type: String },
            number: { type: String, required: true },
            name: { type: String, required: true },
            createdAt: { type: Date, default: Date.now }
        }],
        validate: [arrayLimit, 'Maksimal hanya 4 rekening yang diizinkan.']
    },
    
    // (Tambahkan di bawah field apiKey atau role)
    isApiActive: { type: Boolean, default: true }, // Status on/off API
    telegramWhitelist: { 
        type: [String], 
        validate: [val => val.length <= 3, 'Maksimal 3 ID Telegram diizinkan'] 
    },

    // Statistik Transaksi
    totalTransactions: { type: Number, default: 0 },
    totalSuccess: { type: Number, default: 0 },
    totalCancelled: { type: Number, default: 0 }
});

// Fungsi pembantu untuk melimit array rekening maksimal 4
function arrayLimit(val) {
    return val.length <= 4;
}

const User = mongoose.models.User || mongoose.model('User', userSchema);




// ==========================================
// 1. MODIFIKASI SKEMA DATABASE (TAMBAHAN FIELD)
// ==========================================
// Update skema pengaturan agar mendukung 2 QRIS
const settingSchema = new mongoose.Schema({
    _id: { type: String, default: 'web_settings' },
    site_name: { type: String, default: 'Paymu' },
    description: { type: String, default: 'Paymu - Solusi Payment Gateway Modern.' },
    logo_url: { type: String, default: '' },
    favicon_url: { type: String, default: 'https://files.catbox.moe/2ic08g.png' },
    og_image: { type: String, default: 'https://files.catbox.moe/2ic08g.png' },
    static_qris_1: { type: String, default: '' }, // QRIS Utama
    static_qris_2: { type: String, default: '' }  // QRIS Cadangan
});
const Setting = mongoose.models.Setting || mongoose.model('Setting', settingSchema);

// Update skema transaksi agar mendukung masa kedaluwarsa 24 jam
const transactionSchema = new mongoose.Schema({
    trxId: { type: String, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    type: { type: String, enum: ['deposit', 'payment', 'withdraw'] },
    amount: Number, // Nominal bersih
    fee: Number,    // Kode unik / biaya
    total: Number,  // Total tagihan (amount + fee)
    status: { type: String, default: 'pending' }, // pending, success, cancel
    qrString: String, // String QRIS yang di-generate
    details: { type: Object, default: {} }, 
    createdAt: { type: Date, default: Date.now },
    expiresAt: { type: Date } // Waktu kedaluwarsa (24 jam)
});
const Transaction = mongoose.models.Transaction || mongoose.model('Transaction', transactionSchema);

// Fungsi pembantu untuk memanggil pengaturan
async function getWebSettings() {
    let settings = await Setting.findById('web_settings');
    if (!settings) {
        settings = await Setting.create({ _id: 'web_settings' });
    }
    return settings;
}


const announcementSchema = new mongoose.Schema({
    title: {
        type: String,
        required: [true, 'Judul informasi wajib diisi'],
        trim: true,
        maxlength: [500, 'Judul tidak boleh lebih dari 500 karakter']
    },
    content: {
        type: String,
        required: [true, 'Isi informasi mentah (raw text) wajib diisi'],
        trim: true
        // Frontend akan menangani formatting auto-link, PAYMU merah, dll
    },
    isActive: {
        type: Boolean,
        default: true, // Untuk fitur 'draft' atau menyembunyikan info tanpa menghapus
    },
    // Menambahkan info admin yang membuat (Opsional tapi direkomendasikan)
    createdBy: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User', 
    }
}, { 
    timestamps: true // Otomatis membuat createdAt dan updatedAt
});

// Indexing createdAt untuk pengurutan cepat (Newest First)
announcementSchema.index({ createdAt: -1 });

const Announcement = mongoose.models.Announcement || mongoose.model('Announcement', announcementSchema);



// Penyimpanan OTP Sementara di Memori (Hanya berlaku selama server jalan)
const otpStore = {};

// ==========================================
// MIDDLEWARE: PROTEKSI HYBRID (JWT & API KEY)
// ==========================================
const protect = async (req, res, next) => {
    let token;
    
    // Ambil kredensial dari Header (Format: Bearer <Token/API_Key>)
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }

    if (!token) {
        return res.status(401).json({ success: false, message: 'Akses ditolak. Token atau API Key tidak ditemukan.' });
    }

    try {
        await connectDB();

        // LOGIKA 1: JALUR API KEY (Untuk endpoint dokumentasi/integrasi eksternal)
        if (token.startsWith('PM-')) {
            const user = await User.findOne({ apiKey: token }).select('-password');
            
            if (!user) {
                return res.status(401).json({ success: false, message: 'API Key tidak valid atau tidak terdaftar di sistem.' });
            }
            
            // Validasi apakah status API Key sedang dimatikan (OFF)
            if (user.isApiActive === false) {
                return res.status(403).json({ success: false, message: 'Akses ditolak. Status Integrasi API Anda sedang dinonaktifkan.' });
            }
            
            req.user = user;
            return next();
        } 
        
        // LOGIKA 2: JALUR JWT (Untuk login internal dashboard)
        else {
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            req.user = await User.findById(decoded.id).select('-password');
            
            if (!req.user) {
                return res.status(401).json({ success: false, message: 'Sesi pengguna tidak ditemukan.' });
            }
            
            return next();
        }

    } catch (err) {
        res.status(401).json({ success: false, message: 'Sesi kedaluwarsa atau kredensial tidak valid.' });
    }
};


// Fungsi pembantu untuk membuat ID Transaksi Alphanumeric Acak
function generateAlphanumericTrxId(length = 12) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

// ==========================================
// 2. FUNGSI GENERATE QRIS DINAMIS
// ==========================================
function crc16(str) {
    let crc = 0xFFFF;
    for (let c = 0; c < str.length; c++) {
        crc ^= str.charCodeAt(c) << 8;
        for (let i = 0; i < 8; i++) {
            if (crc & 0x8000) crc = (crc << 1) ^ 0x1021;
            else crc = crc << 1;
        }
    }
    return (crc & 0xFFFF).toString(16).toUpperCase().padStart(4, '0');
}

function generateDynamicQRIS(staticQRIS, amount) {
    if (!staticQRIS) return '';
    let baseQRIS = staticQRIS.slice(0, -8); 
    let amountStr = amount.toString();
    let amountLen = amountStr.length.toString().padStart(2, '0');
    let amountTag = `54${amountLen}${amountStr}`; 
    let toCalculate = baseQRIS + amountTag + "6304"; 
    let newCrc = crc16(toCalculate); 
    return toCalculate + newCrc;
}

// ==========================================
// 4. ENDPOINT: CREATE DEPOSIT (SISTEM NOKOS)
// ==========================================
// Middleware sederhana untuk bypass cek login sementara (Ganti dengan JWT nanti)
const checkAuth = async (req, res, next) => {
    // Simulasi user yang sedang login (Ganti dengan JWT verify nanti)
    await connectDB();
    req.user = await User.findOne(); // Mengambil user pertama untuk testing
    next();
};

// ==========================================
// 1. MIDDLEWARE KHUSUS ADMIN (HYBRID: JWT & CUSTOM HEADER)
// ==========================================
const adminOnly = async (req, res, next) => {
    try {
        // FITUR BARU: Bypass menggunakan API Key Admin khusus dari Header
        const adminKey = req.headers['x-admin-key'];
        
        if (adminKey && adminKey.startsWith('PM-')) {
            // Mencari user berdasarkan API Key dan memastikannya memiliki role 'admin'
            const adminUser = await User.findOne({ apiKey: adminKey, role: 'admin' }).select('-password');
            
            if (adminUser) {
                // Set req.user dengan data admin yang ditemukan dari API Key
                req.user = adminUser;
                return next();
            } else {
                return res.status(401).json({ 
                    success: false, 
                    message: 'Admin API Key tidak valid atau bukan milik Administrator.' 
                });
            }
        }

        // JALUR NORMAL: Jika login melalui dashboard web (menggunakan JWT dari middleware protect)
        if (req.user && req.user.role === 'admin') {
            return next(); 
        } else {
            return res.status(403).json({ 
                success: false, 
                message: 'Akses Ditolak: Rute ini eksklusif hanya dapat dieksekusi oleh Admin.' 
            });
        }
    } catch (error) {
        console.error("Middleware adminOnly Error:", error);
        return res.status(500).json({ success: false, message: 'Terjadi kesalahan pada verifikasi Admin.' });
    }
};


// ==========================================
// MASTER LIST E-WALLET & BANK (SINGLE SOURCE OF TRUTH)
// ==========================================
const FINLOGOS_CDN_BASE = 'https://cdn.jsdelivr.net/npm/idn-finlogos@2/dist/icons';

const EWALLET_CHANNELS = [
    { label: 'ShopeePay', slug: 'shopee-pay' },
    { label: 'AstraPay', slug: 'astra-pay' },
    { label: 'DANA', slug: 'dana' },
    { label: 'GoPay', slug: 'gopay' },
    { label: 'i.saku', slug: 'i-saku' },
    { label: 'KasPro (Maxim)', slug: 'kaspro' },
    { label: 'LinkAja', slug: 'linkaja' },
    { label: 'OVO', slug: 'ovo' }
];

const BANK_CHANNELS = [
    { label: 'ANZ Panin', slug: 'anz' },
    { label: 'Allo Bank', slug: 'allo' },
    { label: 'Amar Bank', slug: 'amar-bank' },
    { label: 'BCA', slug: 'bca' },
    { label: 'BCA Syariah', slug: 'bca-syariah' },
    { label: 'BNI', slug: 'bni' },
    { label: 'BNP PARIBAS Indonesia', slug: 'bnp-paribas' },
    { label: 'BPD NTB', slug: 'bank-bpd-ntb-syariah' },
    { label: 'BPD Riau', slug: 'bank-bpd-riau-kepri' },
    { label: 'BRI', slug: 'bri' },
    { label: 'BTN', slug: 'btn' },
    { label: 'BTPN Syariah', slug: 'btpn-syariah' },
    { label: 'Bangkok Bank Public CO', slug: 'bangkok-bank' },
    { label: 'Bank Aceh / Bank Aceh Syariah', slug: 'bank-bpd-aceh' },
    { label: 'Bank Aladin Syariah', slug: 'aladin' },
    { label: 'Bank Artha Graha INT', slug: 'bank-artha-graha-internasional' },
    { label: 'Bank BJB Syariah', slug: 'bank-bjb-syariah' },
    { label: 'Bank BPD DIY / Syariah', slug: 'bank-bpd-diy' },
    { label: 'Bank BTN Syariah', slug: 'btn-syariah' },
    { label: 'Bank Banten', slug: 'bank-bpd-banten' },
    { label: 'Bank Bengkulu', slug: 'bank-bengkulu' },
    { label: 'Bank Bumi Arta', slug: 'bank-bumi-artha' },
    { label: 'Bank CIMB Niaga', slug: 'cimb-niaga' },
    { label: 'Bank Capital Indonesia', slug: 'bank-capital' },
    { label: 'Bank China Trust Indonesia (CTBC)', slug: 'ctbc-bank' },
    { label: 'Bank Commonwealth', slug: 'commonwealth' },
    { label: 'Bank DBS Indonesia (Digibank)', slug: 'dbs' },
    { label: 'Bank Danamon', slug: 'danamon' },
    { label: 'Bank Danamon Syariah', slug: 'danamon-syariah' },
    { label: 'Bank Ganesha', slug: 'bank-ganesha' },
    { label: 'Bank ICBC Indonesia', slug: 'icbc' },
    { label: 'Bank INA Perdana', slug: 'bank-ina' },
    { label: 'Bank Index Selindo', slug: 'bank-index-selindo' },
    { label: 'Bank India Indonesia', slug: 'bank-of-india-indonesia' },
    { label: 'Bank Jabar & Banten (BJB)', slug: 'bank-bjb' },
    { label: 'Bank Jago / Syariah', slug: 'jago' },
    { label: 'Bank Jambi / Syariah', slug: 'bank-bpd-jambi' },
    { label: 'Bank Jateng / Syariah', slug: 'bank-bpd-jateng' },
    { label: 'Bank Jatim / Syariah', slug: 'bank-bpd-jatim' },
    { label: 'Bank Jtrust Indonesia', slug: 'j-trust-bank' },
    { label: 'Bank KB Bukopin', slug: 'kb-bukopin' },
    { label: 'Bank Kalbar / Syariah', slug: 'bank-bpd-kalbar' },
    { label: 'Bank Kalsel / Syariah', slug: 'bank-bpd-kalsel' },
    { label: 'Bank Lampung', slug: 'bank-lampung' },
    { label: 'Bank Maluku Malut', slug: 'bank-bpd-maluku-malut' },
    { label: 'Bank Mandiri', slug: 'mandiri' },
    { label: 'Bank Mandiri Taspen', slug: 'mandiri-taspen' },
    { label: 'Bank Maspion Indonesia', slug: 'bank-maspion' },
    { label: 'Bank Mayapada International', slug: 'bank-mayapada' },
    { label: 'Bank Maybank Syariah', slug: 'maybank' },
    { label: 'Bank Mayora Indonesia', slug: 'bank-mayora' },
    { label: 'Bank Mestika Dharma', slug: 'bank-mestika-dharma' },
    { label: 'Bank Mizuho Indonesia', slug: 'mizuho-bank' },
    { label: 'Bank Muamalat Indonesia', slug: 'muamalat' },
    { label: 'Bank NTT', slug: 'bank-bpd-ntt' },
    { label: 'Bank Nagari / Syariah', slug: 'bank-nagari' },
    { label: 'Bank Nano Syariah', slug: 'nanobank-syariah' },
    { label: 'Bank National NOBU', slug: 'nobu' },
    { label: 'Bank Neo Commerce (BNC)', slug: 'bnc' },
    { label: 'Bank Of America', slug: 'bank-of-america' },
    { label: 'Bank Of China Limited', slug: 'bank-of-china' },
    { label: 'Bank Panin', slug: 'paninbank' },
    { label: 'Bank Panin Syariah', slug: 'panin-dubai-syariah' },
    { label: 'Bank Papua', slug: 'bank-bpd-papua' },
    { label: 'Bank Pembangunan Daerah Bali', slug: 'bank-bpd-bali' },
    { label: 'Bank Pembangunan Daerah Sulawesi Utara Gorontalo (Bank BSG)', slug: 'bank-bpd-sulutgo' },
    { label: 'Bank Permata / Syariah', slug: 'permata' },
    { label: 'Bank QNB Indonesia', slug: 'qnb' },
    { label: 'Mega', slug: 'mega' },
    { label: 'OCBC / OCBC Syariah', slug: 'ocbc-nisp' },
    { label: 'OK Bank Indonesia', slug: 'ok-bank' },
    { label: 'Prima Bank', slug: 'prima-bank' },
    { label: 'SMBC Indonesia (Jenius)', slug: 'bank-smbc-indonesia' },
    { label: 'SeaBank', slug: 'seabank' },
    { label: 'Standard Chartered Bank', slug: 'standard-chartered' },
    { label: 'Superbank', slug: 'superbank' }
];

const PAYMENT_CHANNEL_MAP = new Map(
    [...EWALLET_CHANNELS, ...BANK_CHANNELS].map(item => [item.label.toLowerCase(), item])
);

// ==========================================
// 2. FUNGSI PEMBANTU: SENSOR PRIVASI
// ==========================================
function maskPrivasi(text) {
    if (!text) return '';
    const str = text.toString();
    
    if (str.length <= 2) {
        return str.charAt(0) + '*';
    }
    if (str.length <= 4) {
        return str.charAt(0) + '*'.repeat(str.length - 2) + str.slice(-1);
    }
    return str.slice(0, 2) + '*'.repeat(str.length - 4) + str.slice(-2);
}

// ==========================================
// FUNGSI PEMBANTU: KIRIM TELEGRAM
// ==========================================
async function sendTelegramNotification(text, options = {}, parseMode = 'Markdown') {
    const botToken = process.env.TELEGRAM_BOT_TOKEN;
    const chatId = process.env.TELEGRAM_OWNER_ID || "8439294209"; 
    
    if (!botToken) return; // Jika token tidak ada di .env, skip notif

    try {
        await axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, {
            chat_id: chatId,
            text: text,
            parse_mode: parseMode,
            ...options // Untuk memasukkan tombol inline keyboard
        });
    } catch (error) {
        console.error("Gagal kirim notif TG:", error.message);
    }
}

// Inisialisasi Google Client
const googleClient = new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
);

// ==========================================
// 3. ENDPOINT: CREATE DEPOSIT (ALUR BARU DENGAN NOTIFIKASI)
// ==========================================
app.post('/api/deposit/create', protect, async (req, res) => {
    const { amount } = req.body; 

    // Minimal deposit Rp 500
    if (!amount || amount < 500) {
        return res.status(400).json({ success: false, message: "Minimal deposit adalah Rp 500" });
    }

    try {
        await connectDB();
        const settings = await Setting.findById('web_settings');
        
        // Cek ketersediaan QRIS di pengaturan database atau fallback ke Env Vercel
        let qris1 = settings?.static_qris_1 || process.env.STATIC_QRIS || '';
        let qris2 = settings?.static_qris_2 || '';
        
        let selectedStaticQRIS = '';
        if (qris1 && qris2) {
            // Jika kedua QRIS terisi, pilih secara acak (random)
            selectedStaticQRIS = Math.random() < 0.5 ? qris1 : qris2;
        } else {
            // Jika hanya ada 1, gunakan yang tersedia
            selectedStaticQRIS = qris1 || qris2;
        }

        if (!selectedStaticQRIS) {
            return res.status(500).json({ success: false, message: 'Sistem pembayaran QRIS belum diaktifkan oleh admin.' });
        }

        // Aturan Biaya / Kode Unik Dinamis
        let uniqueFee = 0;
        if (amount >= 500 && amount <= 999) {
            uniqueFee = Math.floor(Math.random() * (99 - 50 + 1)) + 50; // Rentang 50 - 99
        } else if (amount >= 1000 && amount <= 20000000) {
            uniqueFee = Math.floor(Math.random() * (500 - 100 + 1)) + 100; // Rentang 100 - 500
        } else {
            return res.status(400).json({ success: false, message: 'Nominal deposit melebihi batas maksimal.' });
        }

        const totalPay = amount + uniqueFee; 
        const dynamicQRISString = generateDynamicQRIS(selectedStaticQRIS, totalPay);
        const qrImageBase64 = await qrcode.toDataURL(dynamicQRISString);
        const trxId = generateAlphanumericTrxId(14); // ID Transaksi kombinasi alphanumeric acak

        const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000); // Kadaluarsa dalam 24 Jam

        const newTx = await Transaction.create({
            trxId: trxId,
            userId: req.user._id, 
            type: 'deposit', 
            amount: amount, 
            fee: uniqueFee, 
            total: totalPay, 
            status: 'pending',
            qrString: dynamicQRISString,
            expiresAt: expiresAt
        });

        // ==========================================
        // TRIGGER API NOTIFIKASI USER (TAGIHAN BARU / PENDING)
        // ==========================================
        const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
        const host = req.get('host');
        const dynamicDomain = `${protocol}://${host}`;
        
        axios.post(`${dynamicDomain}/api/notifications/telegram/transaction`, {
            trxId: newTx.trxId,
            status: 'pending'
        }, {
            headers: { 'Authorization': `Bearer ${process.env.PAYHOOK_TOKEN}` }
        }).catch(err => console.error("Gagal trigger notifikasi tagihan baru:", err.message));
        // ==========================================

        res.json({ 
            success: true, 
            data: {
                trxId: trxId, 
                qr_image: qrImageBase64, 
                amount: amount,
                fee: uniqueFee,
                total: totalPay,
                expiresAt: expiresAt,
                status: 'pending'
            }
        });

    } catch (err) { 
        console.error(err);
        res.status(500).json({ success: false, message: 'Gagal memproses pembuatan tagihan deposit.' }); 
    }
});


// ==========================================
// 4. ENDPOINT: CEK STATUS DEPOSIT & NOTIFIKASI TELEGRAM
// ==========================================
app.get('/api/deposit/status/:trxId', protect, async (req, res) => {
    try {
        await connectDB();
        const trx = await Transaction.findOne({ trxId: req.params.trxId, userId: req.user._id });

        if (!trx) {
            return res.status(404).json({ success: false, message: 'Transaksi tidak ditemukan.' });
        }

        // Cek jika status pending sudah melewati batas kedaluwarsa 24 jam
        if (trx.status === 'pending' && Date.now() > new Date(trx.expiresAt).getTime()) {
            trx.status = 'cancel';
            await trx.save();
        }

        res.json({ success: true, status: trx.status, data: trx });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal memeriksa status transaksi.' });
    }
});

// Rute helper eksternal untuk halaman bayar spesifik (paymu.com/member/deposit/:trxId)
app.get('/api/deposit/public-view/:trxId', protect, async (req, res) => {
    try {
        await connectDB();
        const trx = await Transaction.findOne({ trxId: req.params.trxId });
        
        if (!trx) {
            return res.status(404).json({ success: false, message: 'Transaksi tidak ditemukan.' });
        }
        
        // PENGAMAN EKSTRA: Pastikan transaksi ini benar-benar milik user yang sedang login
        if (trx.userId.toString() !== req.user._id.toString()) {
            return res.status(403).json({ success: false, message: 'Akses ditolak. Ini bukan transaksi Anda.' });
        }

        // Cek kedaluwarsa
        if (trx.status === 'pending' && Date.now() > new Date(trx.expiresAt).getTime()) {
            trx.status = 'cancel';
            await trx.save();
        }

        const qrImageBase64 = trx.status === 'pending' ? await qrcode.toDataURL(trx.qrString) : '';
        res.json({ success: true, data: trx, qr_image: qrImageBase64 });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Sistem gagal memuat data transaksi.' });
    }
});


// ==========================================
// 5. UPDATE ENDPOINT WEBHOOK (PENGIRIMAN NOTIFIKASI TELEGRAM)
// ==========================================
app.post('/api/payment-webhook', async (req, res) => {
    try {
        await connectDB();
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];

        // Validasi Token Payhook
        if (token !== process.env.PAYHOOK_TOKEN) {
            return res.status(401).json({ error: 'Unauthorized' });
        }

        const { amount } = req.body; 
        const trx = await Transaction.findOne({ total: amount, type: 'deposit', status: 'pending' });

        if (trx) {
            // Validasi apakah transaksi sudah kadaluarsa
            if (Date.now() > new Date(trx.expiresAt).getTime()) {
                trx.status = 'cancel';
                await trx.save();
                return res.status(200).json({ status: 'expired', message: 'Transaksi sudah melewati batas waktu 24 jam.' });
            }

            // Update status transaksi menjadi sukses
            trx.status = 'success';
            await trx.save();

            const user = await User.findById(trx.userId);
            if (user) {
                // Tambahkan saldo ke akun pengguna
                user.balance += trx.amount; 
                await user.save();
                
                const botToken = process.env.TELEGRAM_BOT_TOKEN; 

                if (botToken) {
                    const timeStr = new Date(trx.createdAt).toLocaleString("id-ID", { timeZone: "Asia/Jakarta" });
                    
                    // 1. FORMAT NOTIFIKASI KE CHANNEL ADMIN (Bersih, Rapi, Tanpa Emoji)
                    const targetChannelId = "-1003833430668";
                    const adminMessage = `
<b>✅ DEPOSIT BERHASIL</b>

<pre>
ID Trx     : ${trx.trxId}
Merchant   : ${user.username}
---------------------------
Nominal    : Rp ${trx.amount.toLocaleString('id-ID')}
Kode Unik  : Rp ${trx.fee.toLocaleString('id-ID')}
Total      : Rp ${trx.total.toLocaleString('id-ID')}
---------------------------
Waktu      : ${timeStr} WIB
Status     : SUCCESS
</pre>
Saldo otomatis masuk ke akun merchant.`.trim();

                    // Eksekusi kirim ke Admin
                    axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                        chat_id: targetChannelId,
                        text: adminMessage,
                        parse_mode: 'HTML'
                    }).catch(e => console.error("Gagal mengirim laporan ke channel Telegram Admin:", e.message));
                }

                // 2. TRIGGER API NOTIFIKASI USER SECARA TERPISAH (BACKGROUND TASK)
                // Memanfaatkan API mandiri yang sudah kita buat sebelumnya
                const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
                const host = req.get('host');
                const dynamicDomain = `${protocol}://${host}`;
                
                axios.post(`${dynamicDomain}/api/notifications/telegram/transaction`, {
                    trxId: trx.trxId,
                    status: 'success'
                }, {
                    headers: { 'Authorization': `Bearer ${process.env.PAYHOOK_TOKEN}` }
                }).catch(err => console.error("Gagal trigger API notifikasi user:", err.message));
                
            }
            return res.status(200).json({ status: 'confirmed', message: 'Deposit otomatis berhasil diproses.' });
        } 

        return res.status(200).json({ status: 'no_match' });
        
    } catch (error) {
        console.error("Webhook Error:", error);
        res.status(500).json({ error: 'Server Error' });
    }
});



// ==========================================
// ENDPOINT: REGISTER LANGSUNG (OTOMATIS GENERATE API KEY)
// ==========================================
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password, recaptchaToken } = req.body;

        // 1. VALIDASI DATA KOSONG
        if (!username || !email || !password) {
            return res.status(400).json({ success: false, message: 'Harap lengkapi semua kolom form!' });
        }

        // 2. VALIDASI RECAPTCHA KE GOOGLE
        if (!recaptchaToken) {
            return res.status(400).json({ success: false, message: 'Harap selesaikan verifikasi reCAPTCHA!' });
        }

        try {
            const verifyUrl = `https://www.google.com/recaptcha/api/siteverify?secret=${process.env.RECAPTCHA_SECRET_KEY}&response=${recaptchaToken}`;
            const recaptchaRes = await axios.post(verifyUrl);

            if (!recaptchaRes.data.success) {
                return res.status(400).json({ success: false, message: 'Verifikasi reCAPTCHA gagal. Silakan muat ulang halaman.' });
            }
        } catch (captchaErr) {
            console.error("Captcha Error:", captchaErr.message);
            return res.status(500).json({ success: false, message: 'Sistem Google reCAPTCHA sedang tidak merespon.' });
        }

        // 3. PENGECEKAN DUPLIKAT DI DATABASE
        await connectDB();

        const userExist = await User.findOne({ username });
        if (userExist) return res.status(400).json({ success: false, message: 'Username sudah terdaftar!' });

        const emailExist = await User.findOne({ email });
        if (emailExist) return res.status(400).json({ success: false, message: 'Email sudah terdaftar!' });

        // 4. HASH PASSWORD
        const hashedPassword = await bcrypt.hash(password, 10);

        // ==========================================
        // FITUR BARU: OTOMATIS GENERATE API KEY SAAT DAFTAR
        // ==========================================
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        let autoApiKey = 'PM-';
        for (let i = 0; i < 29; i++) {
            autoApiKey += chars.charAt(Math.floor(Math.random() * chars.length));
        }
        // ==========================================

        // 5. SIMPAN AKUN KE MONGODB BESERTA API KEY NYA
        const newUser = await User.create({
            username: username, 
            email: email,
            password: hashedPassword,
            balance: 0, 
            role: 'member',
            apiKey: autoApiKey,     // Otomatis terisi string PM-xxxx
            isApiActive: true       // Otomatis aktif berjalan normal
        });

        // 6. NOTIFIKASI TELEGRAM KE OWNER
        const botToken = process.env.TELEGRAM_BOT_TOKEN;
        const ownerId = process.env.TELEGRAM_OWNER_ID;

        if (botToken && ownerId) {
            const timeStr = new Date().toLocaleString("id-ID", { timeZone: "Asia/Jakarta" });
            const tgMessage = `
<b>🚀 NEW USER REGISTERED!</b>

<pre><code class="language-info">
🆔 User ID  : ${newUser._id}
👤 Username : ${username}
📧 Email    : ${email}
🔑 API Key  : ${autoApiKey}
⏰ Waktu    : ${timeStr} WIB
</code></pre>
            `;

            axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                chat_id: ownerId,
                text: tgMessage,
                parse_mode: 'HTML'
            }).catch(e => console.error("Gagal kirim notif TG:", e.message));
        }

        return res.json({ success: true, message: 'Pendaftaran berhasil! Mengalihkan...' });

    } catch (err) {
        console.error("🔥 Register Krusial Error:", err);
        return res.status(500).json({ success: false, message: 'Terjadi kesalahan internal pada sistem backend.' });
    }
});


       


// ==========================================
// ENDPOINT: AMBIL SETTING WEB (UNTUK FRONTEND)
// ==========================================
app.get('/api/settings', async (req, res) => {
    try {
        await connectDB();
        const settings = await getWebSettings();
        res.json({ success: true, data: settings });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Gagal mengambil pengaturan.' });
    }
});

// ==========================================
// ENDPOINT: UPDATE PENGATURAN WEB (KHUSUS ADMIN)
// ==========================================
app.post('/api/admin/settings', protect, adminOnly, async (req, res) => {
    try {
        const { 
            site_name, 
            description, 
            logo_url, 
            favicon_url, 
            og_image, 
            static_qris_1, 
            static_qris_2 
        } = req.body;
        
        // Memanggil fungsi getWebSettings() yang sudah ada di index.js
        const settings = await getWebSettings();
        
        // Update data (memperbolehkan string kosong jika admin ingin mengosongkan)
        if (site_name !== undefined) settings.site_name = site_name;
        if (description !== undefined) settings.description = description;
        if (logo_url !== undefined) settings.logo_url = logo_url;
        if (favicon_url !== undefined) settings.favicon_url = favicon_url;
        if (og_image !== undefined) settings.og_image = og_image;
        if (static_qris_1 !== undefined) settings.static_qris_1 = static_qris_1;
        if (static_qris_2 !== undefined) settings.static_qris_2 = static_qris_2;
        
        await settings.save();
        
        res.json({ 
            success: true, 
            message: 'Pengaturan website berhasil diperbarui secara global!', 
            data: settings 
        });
        
    } catch (error) {
        console.error("Error Update Settings:", error);
        res.status(500).json({ success: false, message: 'Sistem gagal menyimpan pengaturan web.' });
    }
});


// ==========================================
// ENDPOINT: LOGIN & ROLE-BASED REDIRECT
// ==========================================
app.post('/api/auth/login', async (req, res) => {
    try {
        await connectDB();
        const { username, password, recaptchaToken } = req.body; 

        // 1. VALIDASI RECAPTCHA
        if (!recaptchaToken) {
            return res.status(400).json({ success: false, message: 'Harap centang reCAPTCHA!' });
        }
        
        const verifyUrl = `https://www.google.com/recaptcha/api/siteverify?secret=${process.env.RECAPTCHA_SECRET_KEY}&response=${recaptchaToken}`;
        const recaptchaRes = await axios.post(verifyUrl);

        if (!recaptchaRes.data.success) {
            return res.status(400).json({ success: false, message: 'Validasi reCAPTCHA gagal, Anda terdeteksi sebagai bot.' });
        }

        // 2. CARI USER BERDASARKAN USERNAME ATAU EMAIL
        const user = await User.findOne({ 
            $or: [{ username: username }, { email: username }] 
        });

        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ success: false, message: 'Akun tidak ditemukan atau Password salah.' });
        }

        if (!process.env.JWT_SECRET) return res.status(500).json({ success: false, message: 'Server belum dikonfigurasi (JWT_SECRET).' });

        // 3. GENERATE TOKEN & KIRIM ROLE UNTUK REDIRECT
        const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
        
        res.json({ 
            success: true, 
            token, 
            user: { 
                username: user.username, 
                email: user.email,
                role: user.role // Memberikan info role ke frontend
            } 
        });

    } catch (error) {
        res.status(500).json({ success: false, message: 'Kesalahan sistem backend.' });
    }
});


// ==========================================
// ENDPOINT: AMBIL PROFIL & SALDO USER
// ==========================================
app.get('/api/user/profile', protect, async (req, res) => {
    try {
        // req.user sudah berisi data user (termasuk balance) dari middleware protect di atas
        res.json({ success: true, data: req.user });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal mengambil profil user.' });
    }
});

// ==========================================
// ENDPOINT: AMBIL RIWAYAT TRANSAKSI USER
// ==========================================
app.get('/api/transactions/history', protect, async (req, res) => {
    try {
        await connectDB();
        // Cari semua transaksi milik user ini, urutkan dari yang terbaru (createdAt: -1)
        const history = await Transaction.find({ userId: req.user._id }).sort({ createdAt: -1 });
        
        res.json({ success: true, data: history });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal mengambil riwayat transaksi.' });
    }
});


// ==========================================
// 6. ENDPOINT: PENGATURAN & AKSI PROFIL MEMBER
// ==========================================

// A. UBAH USERNAME (PROFIL)
app.post('/api/user/update-profile', protect, async (req, res) => {
    try {
        const { username } = req.body;
        if (!username || username.length < 3) {
            return res.status(400).json({ success: false, message: 'Username minimal 3 karakter.' });
        }

        // Cek apakah username dipakai orang lain
        const existing = await User.findOne({ username, _id: { $ne: req.user._id } });
        if (existing) {
            return res.status(400).json({ success: false, message: 'Username sudah digunakan orang lain.' });
        }

        const user = await User.findById(req.user._id);
        user.username = username;
        await user.save();

        res.json({ success: true, message: 'Profil berhasil diperbarui.', data: { username: user.username } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal memperbarui profil.' });
    }
});

// B. GENERATE / RESET API KEY BARU
app.post('/api/user/reset-apikey', protect, async (req, res) => {
    try {
        const user = await User.findById(req.user._id);
        
        // Generate random string 32 karakter
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        let newKey = 'PM-';
        for (let i = 0; i < 29; i++) {
            newKey += chars.charAt(Math.floor(Math.random() * chars.length));
        }

        user.apiKey = newKey;
        await user.save();

        res.json({ success: true, message: 'API Key berhasil diperbarui!', apiKey: newKey });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal mereset API Key.' });
    }
});

// C. UBAH PASSWORD
app.post('/api/user/change-password', protect, async (req, res) => {
    try {
        const { oldPassword, newPassword } = req.body;
        
        if (!oldPassword || !newPassword || newPassword.length < 6) {
            return res.status(400).json({ success: false, message: 'Data tidak valid atau password baru terlalu pendek.' });
        }

        const user = await User.findById(req.user._id); // Ambil lengkap dengan password untuk diverifikasi
        
        // Verifikasi password lama
        const isMatch = await bcrypt.compare(oldPassword, user.password);
        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Password saat ini salah.' });
        }

        // Hash dan simpan password baru
        const hashedNewPass = await bcrypt.hash(newPassword, 10);
        user.password = hashedNewPass;
        await user.save();

        res.json({ success: true, message: 'Password berhasil diganti.' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal memproses pergantian password.' });
    }
});

// D. HAPUS AKUN PERMANEN
app.delete('/api/user/delete-account', protect, async (req, res) => {
    try {
        const userId = req.user._id;

        // Hapus semua riwayat transaksi yang terkait dengan user ini
        await Transaction.deleteMany({ userId: userId });
        
        // Hapus akun user
        await User.findByIdAndDelete(userId);

        res.json({ success: true, message: 'Akun Anda telah dihapus secara permanen.' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Sistem gagal menghapus akun.' });
    }
});

// ==========================================
// ENDPOINT: PENGATURAN REKENING USER
// ==========================================

app.post('/api/user/add-account', protect, async (req, res) => {
    try {
        await connectDB();
        const rawBank = String(req.body.bank || '').trim();
        const number = String(req.body.number || '').replace(/\s+/g, '');
        const name = String(req.body.name || '').trim();

        const channel = PAYMENT_CHANNEL_MAP.get(rawBank.toLowerCase());
        if (!channel) {
            return res.status(400).json({ success: false, message: 'Jenis bank atau e-Wallet tidak didukung.' });
        }
        if (!/^\d{6,20}$/.test(number)) {
            return res.status(400).json({ success: false, message: 'Nomor rekening/e-Wallet tidak valid.' });
        }
        if (name.length < 2) {
            return res.status(400).json({ success: false, message: 'Nama pemilik rekening wajib diisi.' });
        }

        const newAccount = {
            id: Date.now().toString(),
            bank: channel.label,
            logoSlug: channel.slug,
            number,
            name
        };

        const updatedUser = await User.findOneAndUpdate(
            {
                _id: req.user._id,
                'accounts.3': { $exists: false },
                accounts: { $not: { $elemMatch: { bank: channel.label, number } } }
            },
            { $push: { accounts: newAccount } },
            { new: true }
        ).select('accounts');

        if (!updatedUser) {
            return res.status(400).json({
                success: false,
                message: 'Gagal menambah rekening: batas maksimal 4 rekening atau rekening sudah terdaftar.'
            });
        }

        return res.json({ success: true, message: 'Rekening berhasil disimpan!', data: updatedUser.accounts });
    } catch (error) {
        console.error(error);
        return res.status(500).json({ success: false, message: 'Gagal menyimpan rekening ke database.' });
    }
});


// B. Ambil Daftar Rekening
app.get('/api/user/get-accounts', protect, async (req, res) => {
    try {
        const user = await User.findById(req.user._id).select('accounts');
        res.json({ success: true, data: user.accounts || [] });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal mengambil data rekening.' });
    }
});

app.delete('/api/user/delete-account/:id', protect, async (req, res) => {
    try {
        await connectDB();
        const updatedUser = await User.findByIdAndUpdate(
            req.user._id,
            { $pull: { accounts: { id: req.params.id } } },
            { new: true }
        ).select('accounts');

        if (!updatedUser) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
        }

        res.json({ success: true, message: 'Rekening berhasil dihapus.', data: updatedUser.accounts });
    } catch (error) {
        console.error('Delete account error:', error);
        res.status(500).json({ success: false, message: 'Gagal menghapus rekening.' });
    }
});


// ==========================================
// 3. ENDPOINT ADMIN: UPDATE STATUS WITHDRAW
// ==========================================
app.post('/api/admin/withdraw/update-status', protect, adminOnly, async (req, res) => {
    try {
        const { trxId, status } = req.body; 

        // 1. Cari transaksi berdasarkan ID
        const trx = await Transaction.findOne({ trxId: trxId, type: 'withdraw' });
        
        if (!trx) {
            return res.status(404).json({ success: false, message: 'Transaksi tidak ditemukan.' });
        }

        if (trx.status !== 'pending') {
            return res.status(400).json({ success: false, message: 'Transaksi ini sudah diproses sebelumnya.' });
        }

        const user = await User.findById(trx.userId);
        
        // PENGAMAN 1: Cegah crash jika akun merchant sudah terhapus
        if (!user) {
            return res.status(404).json({ success: false, message: 'Data merchant tidak ditemukan.' });
        }

        // Jika Di-ACC (SUKSES)
        if (status === 'success') {
            trx.status = 'success';
            await trx.save();

            const timeStr = new Date().toLocaleString('id-ID', { 
                timeZone: 'Asia/Jakarta', 
                day: '2-digit', month: 'short', year: 'numeric', 
                hour: '2-digit', minute: '2-digit' 
            });

            // PENGAMAN 2: Gunakan fallback (|| '-') agar tidak crash jika objek kosong
            const bank = trx.details?.bank || '-';
            const rek = trx.details?.number || '-';
            const name = trx.details?.name || '-';
            const amt = trx.amount || 0;
            const fee = trx.fee || 0;
            const tot = trx.total || 0;

            const teleText = `
<b>✅ PENARIKAN DANA BERHASIL</b>

<pre>
ID Trx    : ${trx.trxId}
Merchant  : ${maskPrivasi(user.username)}
Bank/E-W  : ${bank}
Rekening  : ${maskPrivasi(rek)}
Penerima  : ${maskPrivasi(name)}
-------------------------
Nominal   : Rp ${amt.toLocaleString('id-ID')}
Biaya     : Rp ${fee.toLocaleString('id-ID')}
Total     : Rp ${tot.toLocaleString('id-ID')}
Waktu     : ${timeStr} WIB
</pre>
Dana telah sukses ditransfer ke rekening merchant. Terimakasih!`;

            const targetChannelId = "-1003833430668";
            const botToken = process.env.TELEGRAM_BOT_TOKEN; 

            if (botToken) {
                const teleOptions = {
                    inline_keyboard: [
                        [
                            { text: '📢 Channel Paymu', url: 'https://t.me/channelpaymu' },
                            { text: '💬 CS Paymu', url: 'https://wa.me/6283136711869' }
                        ]
                    ]
                };

                // PENGAMAN 3: Tambahkan await dan try-catch khusus Telegram
                try {
                    await axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                        chat_id: targetChannelId,
                        text: teleText,
                        parse_mode: 'HTML',
                        reply_markup: teleOptions
                    });
                } catch (tgError) {
                    console.error("Gagal kirim notif Telegram:", tgError.message);
                    // Kita biarkan lewat agar status transaksi web tetap berubah menjadi sukses
                }
            }

            return res.json({ success: true, message: 'Penarikan disetujui dan berhasil diproses.' });

        } 
        // Jika Ditolak (CANCEL / REJECT)
        else if (status === 'cancel') {
            trx.status = 'cancel';
            await trx.save();

            // Kembalikan saldo utuh ke user (Pastikan ada nilai numerik)
            user.balance += (trx.total || 0);
            await user.save();

            return res.json({ success: true, message: 'Penarikan ditolak. Saldo dikembalikan ke Merchant.' });
        } 
        
        else {
            return res.status(400).json({ success: false, message: 'Status tidak valid.' });
        }

    } catch (error) {
        console.error("Error Update Withdraw:", error);
        res.status(500).json({ success: false, message: 'Sistem gagal memperbarui status penarikan.' });
    }
});


// ==========================================
// ENDPOINT 1: PENARIKAN DANA (CREATE WITHDRAW) - FIX SALDO AMAN & NOTIF RAPI
// ==========================================
app.post('/api/withdraw/create', protect, async (req, res) => {
    try {
        const { amount, accountId } = req.body;

        const withdrawAmount = parseInt(amount);

        // 1. Validasi Input Awal
        if (!withdrawAmount || withdrawAmount < 10000) {
            return res.status(400).json({ success: false, message: 'Minimal penarikan adalah Rp 10.000' });
        }
        if (!accountId) {
            return res.status(400).json({ success: false, message: 'Harap pilih rekening tujuan penarikan' });
        }

        // ==========================================
        // FITUR BARU: KALKULASI FEE DINAMIS
        // ==========================================
        let withdrawFee = 0;
        
        // Rp 10.000 - Rp 99.999 -> Fee Rp 1.000
        if (withdrawAmount >= 10000 && withdrawAmount < 100000) {
            withdrawFee = 1000;
        } 
        // Rp 100.000 - Rp 999.999 -> Fee Rp 2.000
        else if (withdrawAmount >= 100000 && withdrawAmount < 1000000) {
            withdrawFee = 2000;
        } 
        // Rp 1.000.000 - Rp 20.000.000 -> Fee 2%
        else if (withdrawAmount >= 1000000 && withdrawAmount <= 20000000) {
            withdrawFee = Math.floor(withdrawAmount * 0.02); // Dikalikan 2% dan dibulatkan
        } 
        // Pengaman jika lebih dari 20 Juta
        else if (withdrawAmount > 20000000) {
            return res.status(400).json({ success: false, message: 'Maksimal penarikan adalah Rp 20.000.000' });
        }
        // ==========================================

        const totalDeduction = withdrawAmount + withdrawFee;

        // 2. Ambil Data User & Cek Rekening
        const user = await User.findById(req.user._id);
        const selectedAccount = user.accounts.find(acc => acc.id === accountId);

        if (!selectedAccount) {
            return res.status(400).json({ success: false, message: 'Rekening tujuan tidak valid atau tidak ditemukan.' });
        }

        // 3. Cek Saldo Mencukupi
        if (user.balance < totalDeduction) {
            return res.status(400).json({ 
                success: false, 
                message: `Saldo tidak cukup. Saldo Anda: Rp ${user.balance}, Total dibutuhkan: Rp ${totalDeduction}` 
            });
        }

        // 4. Potong Saldo Sementara
        user.balance -= totalDeduction;
        await user.save();

        let newWithdraw;

        // 5. Coba Buat Record Transaksi (Dibungkus Try-Catch Khusus untuk Rollback)
        try {
            const trxId = 'WD-' + Date.now() + Math.floor(Math.random() * 1000);
            newWithdraw = new Transaction({
                trxId: trxId,
                userId: user._id,
                type: 'withdraw',
                amount: withdrawAmount,
                fee: withdrawFee, // Menyimpan fee dinamis yang baru dihitung
                total: totalDeduction,
                status: 'pending',
                details: {
                    bank: selectedAccount.bank,
                    number: selectedAccount.number,
                    name: selectedAccount.name
                }
            });

            await newWithdraw.save();
        } catch (trxError) {
            // JIKA GAGAL MENYIMPAN TRANSAKSI -> ROLLBACK (KEMBALIKAN) SALDO!
            user.balance += totalDeduction;
            await user.save();
            console.error("Gagal save transaksi, saldo di-rollback:", trxError);
            return res.status(500).json({ success: false, message: 'Gagal membuat transaksi. Saldo Anda telah dikembalikan.' });
        }

        // 6. Kirim Notifikasi Telegram (Format HTML & Pre yang Rapi dipertahankan)
        const timeStr = new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' });
        const waText = `
<b>🔔 PENGAJUAN WITHDRAW BARU</b>

<pre>
ID Trx     : ${newWithdraw.trxId}
Merchant   : ${maskPrivasi(user.username)}
---------------------------
Bank/E-W   : ${selectedAccount.bank}
Rekening   : ${maskPrivasi(selectedAccount.number)}
Penerima   : ${maskPrivasi(selectedAccount.name)}
---------------------------
Nominal    : Rp ${withdrawAmount.toLocaleString('id-ID')}
Total      : Rp ${totalDeduction.toLocaleString('id-ID')}
Waktu      : ${timeStr} WIB
</pre>
Mohon segera diproses di halaman Admin.`.trim();

        // Panggil fungsi notifikasi dengan parameter 'HTML' agar tag <pre> terbaca
        await sendTelegramNotification(waText, {}, 'HTML'); 

        res.json({ success: true, message: 'Pengajuan penarikan dana berhasil dibuat dan sedang diproses.', data: newWithdraw });

    } catch (error) {
        console.error("Error Withdraw:", error);
        res.status(500).json({ success: false, message: 'Sistem gagal memproses penarikan dana.' });
    }
});



// ==========================================
// ENDPOINT 1: AMBIL INFORMASI (UNTUK DASHBOARD MEMBER)
// ==========================================
// Path sesuai fetch di dashboard.html: /api/announcements
// Rute ini public/dijaga protect (tergantung preferensi), 
// karena isinya info publik sistem.
app.get('/api/announcements', async (req, res) => {
    try {
        // Ambil info yang aktif, urutkan terbaru (DESC), batasi maksimal 10
        const announcements = await Announcement.find({ isActive: true })
            .sort({ createdAt: -1 }) // Terbaru di atas
            .limit(10); // Batasi maksimal 10 sesuai permintaan

        res.json({ success: true, data: announcements });
    } catch (error) {
        console.error("Error Fetch Announcements:", error);
        res.status(500).json({ success: false, message: 'Gagal memuat papan informasi.' });
    }
});

// ==========================================
// ENDPOINT 2: ADD INFORMASI BARU (KHUSUS ADMIN)
// ==========================================
// Path: POST /api/admin/announcements
// Dijaga ketat oleh protect dan adminOnly middleware
app.post('/api/admin/announcements', protect, adminOnly, async (req, res) => {
    try {
        const { title, content } = req.body;

        // 1. Validasi Input Dasar
        if (!title || !content) {
            return res.status(400).json({ success: false, message: 'Judul dan isi informasi wajib diisi.' });
        }

        if (title.length > 1200) {
            return res.status(400).json({ success: false, message: 'Judul terlalu panjang (maksimal 200 karakter).' });
        }

        // 2. Buat dan Simpan Data
        const newAnnouncement = new Announcement({
            title,
            content,
            createdBy: req.user._id // Catat ID admin yang membuat
        });

        await newAnnouncement.save();

        res.status(201).json({ 
            success: true, 
            message: 'Informasi/Pengumuman baru berhasil dipublish.', 
            data: newAnnouncement 
        });

    } catch (error) {
        console.error("Error Create Announcement:", error);
        // Tangani error validasi mongoose jika ada
        if (error.name === 'ValidationError') {
            const messages = Object.values(error.errors).map(val => val.message);
            return res.status(400).json({ success: false, message: messages.join(', ') });
        }
        res.status(500).json({ success: false, message: 'Sistem gagal menambahkan informasi.' });
    }
});


// ==========================================
// ENDPOINT 3: HAPUS INFORMASI (KHUSUS ADMIN)
// ==========================================
// Path: DELETE /api/admin/announcements/:id
// Untuk manajemen data admin jika info sudah tidak relevan
app.delete('/api/admin/announcements/:id', protect, adminOnly, async (req, res) => {
    try {
        const result = await Announcement.findByIdAndDelete(req.params.id);
        
        if (!result) {
            return res.status(404).json({ success: false, message: 'Data informasi tidak ditemukan.' });
        }

        res.json({ success: true, message: 'Informasi berhasil dihapus permanen.' });
    } catch (error) {
        console.error("Error Delete Announcement:", error);
        res.status(500).json({ success: false, message: 'Gagal menghapus data.' });
    }
});

// (Opsional) Endpoint untuk Update/Edit berita jika diperlukan Admin


// Endpoint untuk mengambil SEMUA transaksi sistem untuk Admin
app.get('/api/admin/transactions', protect, adminOnly, async (req, res) => {
    try {
        // Ambil semua transaksi dan sertakan detail username dari relasi userId
        const history = await Transaction.find({}).sort({ createdAt: -1 }).populate('userId', 'username');
        res.json({ success: true, data: history });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal mengambil riwayat transaksi global.' });
    }
});

// Endpoint untuk mengambil Total User dan Total Saldo Gabungan
app.get('/api/admin/users/stats', protect, adminOnly, async (req, res) => {
    try {
        const totalUsers = await User.countDocuments({ role: 'member' });
        
        // Aggregate untuk menjumlahkan semua balance user
        const balanceAgg = await User.aggregate([
            { $match: { role: 'member' } },
            { $group: { _id: null, totalBalance: { $sum: "$balance" } } }
        ]);

        const totalBalance = balanceAgg.length > 0 ? balanceAgg[0].totalBalance : 0;

        res.json({ success: true, data: { totalUsers, totalBalance } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal memuat statistik user.' });
    }
});

// ==========================================
// ENDPOINT ADMIN: UPDATE STATUS DEPOSIT
// ==========================================
app.post('/api/admin/deposit/update-status', protect, adminOnly, async (req, res) => {
    try {
        const { trxId, status } = req.body; 

        const trx = await Transaction.findOne({ trxId: trxId, type: 'deposit' });
        if (!trx) return res.status(404).json({ success: false, message: 'Transaksi tidak ditemukan.' });
        if (trx.status !== 'pending') return res.status(400).json({ success: false, message: 'Transaksi ini sudah diproses.' });

        const user = await User.findById(trx.userId);

        if (status === 'success') {
            trx.status = 'success';
            await trx.save();
            
            // Tambahkan balance ke user
            user.balance += trx.amount;
            await user.save();

            // NOTIFIKASI OTOMATIS KE CHANNEL TELEGRAM TARGET (-1003833430668)
            const targetChannelId = "-1003833430668";
            const botToken = process.env.TELEGRAM_BOT_TOKEN; 

            if (botToken) {
                const timeStr = new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' });
                
                // Tampilan notifikasi lama dipertahankan sepenuhnya
                const tgMessage = `
<b>✅ DEPOSIT BERHASIL</b>

<pre>
ID Trx     : ${trx.trxId}
Merchant   : ${user.username}
---------------------------
Nominal    : Rp ${trx.amount.toLocaleString('id-ID')}
Kode Unik  : Rp ${trx.fee.toLocaleString('id-ID')}
Total      : Rp ${trx.total.toLocaleString('id-ID')}
---------------------------
Waktu      : ${timeStr} WIB
Status     : SUCCESS
</pre>
Saldo otomatis masuk ke akun merchant.`.trim();


                // Konfigurasi Tombol Inline Keyboard Telegram
                const teleOptions = {
                    inline_keyboard: [
                        [
                            { text: '📢 Channel Paymu', url: 'https://t.me/channelpaymu' },
                            { text: '💬 CS Paymu', url: 'https://wa.me/6283136711869' }
                        ]
                    ]
                };

                axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                    chat_id: targetChannelId,
                    text: tgMessage,
                    parse_mode: 'HTML',
                    reply_markup: teleOptions
                }).catch(e => console.error("Gagal mengirim laporan ke channel Telegram:", e.message));
            }

            // ==========================================
            // TRIGGER API NOTIFIKASI USER (STATUS SUCCESS)
            // ==========================================
            // Memanggil route notifikasi terpisah agar user di whitelist juga menerimanya
            const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
            const host = req.get('host');
            const dynamicDomain = `${protocol}://${host}`;
            
            axios.post(`${dynamicDomain}/api/notifications/telegram/transaction`, {
                trxId: trx.trxId,
                status: 'success'
            }, {
                headers: { 'Authorization': `Bearer ${process.env.PAYHOOK_TOKEN}` }
            }).catch(err => console.error("Gagal trigger notifikasi user:", err.message));
            // ==========================================
            
            return res.json({ success: true, message: 'Deposit disetujui, saldo masuk ke user dan notifikasi terkirim ke Channel.' });

        } else if (status === 'cancel') {
            trx.status = 'cancel';
            await trx.save();
            return res.json({ success: true, message: 'Deposit ditolak dan dibatalkan.' });
        } else {
            return res.status(400).json({ success: false, message: 'Status tidak valid.' });
        }

    } catch (error) {
        console.error("Error Update Deposit:", error);
        res.status(500).json({ success: false, message: 'Gagal memperbarui status deposit.' });
    }
});


// ==========================================
// 1. Ambil Semua Daftar Member (DENGAN KALKULASI STATISTIK REAL-TIME)
// ==========================================
app.get('/api/admin/users', protect, adminOnly, async (req, res) => {
    try {
        const users = await User.find({}).sort({ createdAt: -1 }).lean();
        const allTrx = await Transaction.find({});

        const usersWithStats = users.map(user => {
            // PENGAMAN DITAMBAHKAN DI SINI: Validasi t.userId & user._id
            const userTransactions = allTrx.filter(t => {
                return t.userId && user._id && t.userId.toString() === user._id.toString();
            });

            let depositSuccess = 0;
            let wdSuccess = 0;
            let totalSuccess = 0;
            let totalCancelled = 0;

            userTransactions.forEach(t => {
                if (t.status === 'success' || t.status === 'completed') {
                    totalSuccess++;
                    if (t.type === 'deposit') depositSuccess++;
                    if (t.type === 'withdraw') wdSuccess++;
                } else if (t.status === 'cancel') {
                    totalCancelled++;
                }
            });

            return {
                ...user,
                totalTransactions: userTransactions.length,
                totalSuccess: totalSuccess,
                totalCancelled: totalCancelled,
                depositSuccess: depositSuccess, 
                wdSuccess: wdSuccess            
            };
        });

        res.json({ success: true, data: usersWithStats });
    } catch (err) {
        console.error("Error Get Users:", err);
        res.status(500).json({ success: false, message: 'Gagal mengambil data user.' });
    }
});


// ==========================================
// 2. Tambah/Kurangi Saldo (Update Balance)
// ==========================================
app.post('/api/admin/users/update-balance', protect, adminOnly, async (req, res) => {
    try {
        const { userId, amount, action } = req.body;
        const val = parseInt(amount);

        if (!val || val <= 0) {
            return res.status(400).json({ success: false, message: 'Nominal tidak valid.' });
        }

        // PENGAMAN: Cek apakah format ID valid sebelum query ke database
        if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
            return res.status(400).json({ success: false, message: 'Format ID User tidak valid.' });
        }

        const targetUser = await User.findById(userId);

        if (!targetUser) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan di database.' });
        }

        if (action === 'add') {
            targetUser.balance += val;
        } else if (action === 'sub') {
            if (targetUser.balance < val) {
                return res.status(400).json({ success: false, message: 'Saldo kurang untuk dipotong.' });
            }
            targetUser.balance -= val;
        }

        await targetUser.save();
        res.json({ success: true, message: `Saldo berhasil di${action === 'add' ? 'tambahkan' : 'kurangi'}.` });
    } catch (err) { 
        console.error("Error Update Balance:", err);
        res.status(500).json({ success: false, message: 'Terjadi kesalahan sistem saat update saldo.' }); 
    }
});


// ==========================================
// 3. Reset Password (Nodemailer) - Dynamic Domain & Neo-Brutalism UI
// ==========================================
app.post('/api/admin/users/reset-password', protect, adminOnly, async (req, res) => {
    try {
        const { userId } = req.body;

        // PENGAMAN: Cek format ID Valid
        if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
            return res.status(400).json({ success: false, message: 'Format ID User tidak valid.' });
        }

        const targetUser = await User.findById(userId);
        if (!targetUser) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
        }

        // Generate password acak 8 karakter
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        let newTempPassword = '';
        for (let i = 0; i < 8; i++) newTempPassword += chars.charAt(Math.floor(Math.random() * chars.length));

        // Enkripsi dan simpan password baru
        const hashedPassword = await bcrypt.hash(newTempPassword, 10);
        targetUser.password = hashedPassword;
        await targetUser.save();

        // MENENTUKAN DOMAIN DINAMIS DARI REQUEST
        // Menggunakan 'x-forwarded-proto' untuk kompatibilitas jika di-deploy di Vercel/Proxy
        const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
        const host = req.get('host');
        const dynamicDomain = `${protocol}://${host}`;
        // Catatan: Tautan diarahkan ke /member/register sesuai permintaan. 
        // Jika ingin ke halaman masuk, cukup ganti menjadi /member/login
        const actionLink = `${dynamicDomain}/member/register`;

        const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true, // Gunakan SSL/TLS
    auth: { 
        user: process.env.EMAIL_USER, 
        pass: process.env.EMAIL_PASS 
    }
});


                const mailOptions = {
            from: `"Admin Paymu" <${process.env.EMAIL_USER}>`,
            to: targetUser.email,
            subject: 'Notifikasi Sistem: Reset Password Akun',
            
            // 1. PLAIN TEXT FALLBACK (Sangat penting agar tidak masuk Spam)
            text: `Halo ${targetUser.username}, password Anda berhasil diatur ulang. Password sementara Anda: ${newTempPassword}. Segera login di ${actionLink} dan ganti password Anda di menu profil.`,

            // 2. TEMPLATE EMAIL NEO-BRUTALISM (Lebih Compact & Profesional)
            html: `<!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
            </head>
            <body style="margin: 0; padding: 0; background-color: #f0f4f8; font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #111827;">
                <div style="padding: 30px 15px;">
                    
                    <!-- Main Card (Ukuran Sedang / Compact) -->
                    <div style="max-width: 420px; margin: 0 auto; background: #ffffff; border: 3px solid #111827; border-radius: 12px; padding: 25px; box-shadow: 5px 5px 0px #111827;">
                        
                        <!-- Header / Lencana -->
                        <div style="text-align: center; margin-bottom: 20px;">
                            <span style="display: inline-block; background: #111827; color: #ffffff; padding: 6px 14px; font-size: 14px; font-weight: 800; letter-spacing: 2px; text-transform: uppercase; border-radius: 6px;">
                                Paymu Admin
                            </span>
                        </div>
                        
                        <p style="font-size: 14px; margin-bottom: 12px; line-height: 1.6;">
                            Halo <strong style="background: #fde047; padding: 2px 6px; border: 2px solid #111827; border-radius: 4px;">${targetUser.username}</strong>,
                        </p>
                        
                        <p style="font-size: 13px; margin-bottom: 20px; line-height: 1.6; color: #4b5563;">
                            Sistem kami mencatat bahwa <em>password</em> akun Anda baru saja <strong>diatur ulang</strong> oleh Administrator. Berikut adalah detail kredensial sementara Anda:
                        </p>
                        
                        <!-- Password Box (Aesthetic & Proporsional) -->
                        <div style="background: #fef08a; padding: 15px; border: 3px solid #111827; border-radius: 8px; box-shadow: 3px 3px 0px #111827; text-align: center; margin: 25px 0;">
                            <div style="font-size: 11px; font-weight: 800; text-transform: uppercase; margin-bottom: 6px; color: #4b5563;">
                                Kunci Akses Sementara
                            </div>
                            <div style="font-size: 24px; font-weight: 900; letter-spacing: 4px; font-family: monospace, monospace; color: #111827;">
                                ${newTempPassword}
                            </div>
                        </div>
                        
                        <!-- Warning Banner (Lebih Halus) -->
                        <div style="background: #fee2e2; border: 2px solid #ef4444; padding: 10px 12px; font-size: 12px; font-weight: 600; border-radius: 6px; margin-bottom: 25px; line-height: 1.5; color: #991b1b;">
                            <strong><em>Perhatian:</em></strong> Segera lakukan <em>login</em> dan ubah password ini di menu pengaturan profil demi menjaga keamanan data Anda.
                        </div>

                        <!-- Action Button -->
                        <a href="${actionLink}" style="display: block; background: #3b82f6; color: #ffffff; text-decoration: none; padding: 12px; border: 3px solid #111827; border-radius: 8px; box-shadow: 4px 4px 0px #111827; font-weight: 800; font-size: 13px; text-transform: uppercase; text-align: center;">
                            Akses Dashboard
                        </a>

                    </div>
                    
                    <!-- Footer -->
                    <div style="max-width: 420px; margin: 20px auto 0; text-align: center; font-size: 11px; font-weight: 600; color: #6b7280; line-height: 1.5;">
                        Pesan otomatis ini dihasilkan secara internal.<br>
                        Tautan valid untuk domain: <span style="color: #374151;">${dynamicDomain}</span>
                    </div>

                </div>
            </body>
            </html>`
        };


        await transporter.sendMail(mailOptions);
        res.json({ success: true, message: 'Sandi baru telah dikirim ke email user.' });
    } catch (err) {
        console.error("Error Reset Password:", err);
        res.status(500).json({ success: false, message: 'Gagal mengirim email reset sandi. Pastikan konfigurasi SMTP benar.' });
    }
});


// ==========================================
// 4. Bersihkan (Hapus) Riwayat Transaksi Member
// ==========================================
app.delete('/api/admin/users/:id/history', protect, adminOnly, async (req, res) => {
    try {
        const userId = req.params.id;

        // PENGAMAN: Cek format ID
        if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
            return res.status(400).json({ success: false, message: 'Format ID User tidak valid.' });
        }

        const targetUser = await User.findById(userId);
        if (!targetUser) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
        }

        await Transaction.deleteMany({ userId: targetUser._id });

        // Reset statistik user
        targetUser.totalTransactions = 0;
        targetUser.totalSuccess = 0;
        targetUser.totalCancelled = 0;
        await targetUser.save();

        res.json({ success: true, message: 'Riwayat transaksi berhasil dibersihkan.' });
    } catch (err) {
        console.error("Error Clear History:", err);
        res.status(500).json({ success: false, message: 'Sistem gagal menghapus riwayat transaksi.' });
    }
});


// ==========================================
// 5. Hapus Akun Permanen
// ==========================================
app.delete('/api/admin/users/:id', protect, adminOnly, async (req, res) => {
    try {
        const userId = req.params.id;

        // PENGAMAN: Cek format ID
        if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
            return res.status(400).json({ success: false, message: 'Format ID User tidak valid.' });
        }

        const targetUser = await User.findById(userId);
        if (!targetUser) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
        }

        await Transaction.deleteMany({ userId: targetUser._id }); 
        await User.findByIdAndDelete(targetUser._id); 

        res.json({ success: true, message: 'Akun dan semua data terkait dihapus permanen.' });
    } catch (err) {
        console.error("Error Delete Account:", err);
        res.status(500).json({ success: false, message: 'Sistem gagal menghapus akun.' });
    }
});

// ==========================================
// ENDPOINT: GOOGLE SSO (LOGIN & REGISTER OTOMATIS)
// ==========================================

// 1. Redirect User ke Halaman Login Google
app.get('/api/auth/google', (req, res) => {
    const url = googleClient.generateAuthUrl({
        access_type: 'offline',
        scope: ['profile', 'email'],
        prompt: 'consent'
    });
    res.redirect(url);
});

// 2. Callback dari Google setelah User Memilih Akun
app.get('/api/auth/google/callback', async (req, res) => {
    const { code } = req.query;

    // Jika user membatalkan login
    if (!code) {
        return res.redirect('/member/login?error=access_denied');
    }

    try {
        await connectDB();

        // Tukar kode dengan token dari Google
        const { tokens } = await googleClient.getToken(code);
        googleClient.setCredentials(tokens);

        // Ambil data profil dari Google
        const ticket = await googleClient.verifyIdToken({
            idToken: tokens.id_token,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const payload = ticket.getPayload();
        const { email, name, sub } = payload; 

        // Cek apakah email sudah terdaftar di database kita
        let user = await User.findOne({ email });

        if (!user) {
            // JIKA BELUM TERDAFTAR: Lakukan Auto-Register
            const randomPassword = Math.random().toString(36).slice(-12) + Date.now().toString(36);
            const hashedPassword = await bcrypt.hash(randomPassword, 10);

            const baseUsername = email.split('@')[0].replace(/[^a-zA-Z0-9]/g, '');
            const uniqueUsername = baseUsername + Math.floor(Math.random() * 1000);

            user = await User.create({
                username: uniqueUsername,
                email: email,
                password: hashedPassword,
                balance: 0,
                role: 'member'
            });

            // NOTIFIKASI TELEGRAM FORMAT NEAT & TERSTRUKTUR SEPERTI REGISTER MANUAL
            const botToken = process.env.TELEGRAM_BOT_TOKEN;
            const ownerId = process.env.TELEGRAM_OWNER_ID;
            
            if (botToken && ownerId) {
                const timeStr = new Date().toLocaleString("id-ID", { timeZone: "Asia/Jakarta" });
                const tgMessage = `
<b>🚀 NEW USER REGISTERED VIA GOOGLE!</b>

<pre><code class="language-info">
🆔 User ID  : ${user._id}
👤 Username : ${user.username}
📧 Email    : ${user.email}
🔑 Metode   : GOOGLE OAUTH 2.0
⏰ Waktu    : ${timeStr} WIB
</code></pre>
                `.trim();

                axios.post(`https://api.telegram.org/bot${botToken}/sendMessage`, { 
                    chat_id: ownerId, 
                    text: tgMessage, 
                    parse_mode: 'HTML' 
                }).catch((e) => console.error("Gagal kirim notif TG Google Register:", e.message));
            }
        }

        // JIKA SUDAH TERDAFTAR: Ambil Token Akses JWT
        const jwtToken = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });

        // Ambil Pengaturan Web untuk memuat Logo Dinamis
        const settings = await Setting.findById('web_settings');
        const webLogo = settings?.logo_url || 'https://files.catbox.moe/hksbz6.jpg';
        const webName = settings?.site_name || 'Paymu';

        // Tampilan Sinkronisasi Sesi Keren Elegan Profesional (Neo-Brutalism)
        res.send(`
            <!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Menyinkronkan Sesi - ${webName}</title>

<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">

<style>
:root{
  --ink:#16140f;
  --paper:#f4ede0;
  --paper-2:#eee3cf;
  --card:#fffaf0;
  --accent-a:#ff5e3a;
  --accent-b:#1f7a5c;
  --accent-c:#f2b705;
  --accent-d:#3a5ba0;
  --muted:#5b5645;
  --bw:2px;
}
*{box-sizing:border-box;}
html,body{height:100%;}
body{
  margin:0;
  background:
    radial-gradient(circle at 1px 1px, rgba(22,20,15,.06) 1px, transparent 1.6px) 0 0/22px 22px,
    var(--paper);
  color:var(--ink);
  font-family:'Space Grotesk', sans-serif;
  font-size:15px;
  display:flex; flex-direction:column; align-items:center; justify-content:center;
  padding:24px 18px;
  overflow:hidden;
  position:relative;
}
code, .mono{font-family:'JetBrains Mono', monospace;}

/* Ambient floating blobs */
.ambient{position:fixed; inset:0; z-index:-1; overflow:hidden; pointer-events:none;}
.blob{position:absolute; border-radius:50%; filter:blur(50px); opacity:.35; will-change:transform;}
.blob-1{width:280px; height:280px; background:var(--accent-d); top:-80px; left:-60px; animation:float1 16s ease-in-out infinite;}
.blob-2{width:240px; height:240px; background:var(--accent-a); bottom:-70px; right:-50px; animation:float2 19s ease-in-out infinite;}
.blob-3{width:180px; height:180px; background:var(--accent-c); top:45%; right:8%; animation:float3 14s ease-in-out infinite;}
@keyframes float1{0%,100%{transform:translate(0,0);} 50%{transform:translate(30px,40px);}}
@keyframes float2{0%,100%{transform:translate(0,0);} 50%{transform:translate(-35px,-25px);}}
@keyframes float3{0%,100%{transform:translate(0,0) scale(1);} 50%{transform:translate(-20px,25px) scale(1.08);}}
@media (max-width:600px){
  .blob-1{width:200px; height:200px;}
  .blob-2{width:170px; height:170px;}
  .blob-3{display:none;}
}
@media (prefers-reduced-motion: reduce){ .blob{animation:none;} }

/* Chrome-style top progress line */
.chrome-progress-line{
  position:fixed; top:0; left:0; height:3px; background:var(--accent-d); width:0%;
  z-index:50; animation:fillProgress 1.2s cubic-bezier(.25,.8,.25,1) forwards;
}

@keyframes riseIn{ from{opacity:0; transform:translateY(18px);} to{opacity:1; transform:translateY(0);} }

/* Sync card */
.sync-container{
  width:100%; max-width:360px;
  background:var(--card);
  border:var(--bw) solid var(--ink);
  border-radius:20px;
  box-shadow:0 14px 40px rgba(22,20,15,.10), 0 2px 0 var(--ink);
  padding:34px 30px 28px;
  display:flex; flex-direction:column; align-items:center; gap:16px;
  text-align:center;
  position:relative; z-index:5;
  animation:riseIn .55s cubic-bezier(.2,.9,.25,1) both;
}

.brand-logo{max-height:60px; width:auto; object-fit:contain; display:block; border-radius:10px;}

.sync-icon{
  width:46px; height:46px; border-radius:50%;
  background:var(--paper-2); border:1.5px solid var(--ink);
  display:flex; align-items:center; justify-content:center;
  animation:pulseIcon 1.6s ease-in-out infinite;
}
.sync-icon svg{width:22px; height:22px; stroke:var(--ink); stroke-width:2.2; fill:none;}
@keyframes pulseIcon{
  0%,100%{ transform:scale(1); box-shadow:0 0 0 0 rgba(58,91,160,.18); }
  50%{ transform:scale(1.06); box-shadow:0 0 0 8px rgba(58,91,160,0); }
}

.sync-title{font-size:1.05rem; font-weight:800; color:var(--ink); letter-spacing:-.1px;}
.sync-subtitle{
  font-size:11.5px; font-weight:700; color:var(--muted); text-transform:uppercase; letter-spacing:.6px;
  background:var(--paper-2); border:1.5px solid var(--ink); border-radius:999px; padding:4px 14px;
  margin-top:-6px;
}

/* Progress bar */
.bar-container{
  width:100%; height:10px; background:var(--paper);
  border:1.5px solid var(--ink); border-radius:999px;
  overflow:hidden; position:relative; margin-top:4px;
}
.bar-fill{
  height:100%; width:0%; background:var(--accent-b); border-radius:999px;
  animation:fillProgress 1.2s cubic-bezier(.25,.8,.25,1) forwards;
}

@keyframes fillProgress{ 0%{width:0%;} 100%{width:100%;} }

.sync-footnote{
  font-size:10.5px; font-weight:600; color:var(--muted); letter-spacing:.3px;
}

@media (max-width:480px){
  .sync-container{padding:28px 22px 22px; border-radius:18px;}
  .sync-title{font-size:.98rem;}
}
</style>
</head>
<body>

<div class="ambient">
  <div class="blob blob-1"></div>
  <div class="blob blob-2"></div>
  <div class="blob blob-3"></div>
</div>

<div class="chrome-progress-line"></div>

<div class="sync-container">
  <img src="${webLogo}" alt="Logo" class="brand-logo">

  <div class="sync-icon">
    <svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36"></path><polyline points="21 3 21 9 15 9"></polyline></svg>
  </div>

  <div class="sync-title">Sinkronisasi Akun</div>
  <div class="sync-subtitle">Mempersiapkan Sesi Integrasi Google</div>

  <div class="bar-container">
    <div class="bar-fill"></div>
  </div>

  <div class="sync-footnote">Mohon tunggu, jangan tutup halaman ini...</div>
</div>

<script>
    // Menginjeksi data otentikasi sesi langsung ke LocalStorage perangkat klien
    localStorage.setItem('paymu_token', '${jwtToken}');
    localStorage.setItem('paymu_username', '${user.username}');
    localStorage.setItem('paymu_role', '${user.role}');

    // Alihkan halaman secara otomatis setelah bar pengisian penuh
    setTimeout(() => {
        if ('${user.role}' === 'admin' || '${user.role}' === 'superadmin') {
            window.location.href = '/admin/dashboard';
        } else {
            window.location.href = '/member/dashboard';
        }
    }, 1200);
</script>
</body>
</html>
        `);

    } catch (error) {
        console.error("Google Auth Error:", error);
        res.redirect('/member/login?error=google_auth_failed');
    }
});

// ==========================================
// B. REQUEST OTP: UNTUK GANTI PASSWORD (NODEMAILER)
// ==========================================
app.post('/api/user/request-password-otp', protect, async (req, res) => {
    try {
        const { oldPassword, newPassword } = req.body;
        if (!oldPassword || !newPassword || newPassword.length < 6) {
            return res.status(400).json({ success: false, message: 'Data tidak valid atau password terlalu pendek.' });
        }

        const user = await User.findById(req.user._id);
        const isMatch = await bcrypt.compare(oldPassword, user.password);
        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Password saat ini salah.' });
        }

        // Generate 6 digit angka OTP acak
        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        
        // Simpan ke otpStore dengan masa kedaluwarsa 5 menit
        otpStore[user._id.toString() + '_pwd'] = {
            code: otp,
            expiresAt: Date.now() + 5 * 60 * 1000
        };

        // Menentukan Domain Dinamis
        const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
        const host = req.get('host');
        const dynamicDomain = `${protocol}://${host}`;

        const transporter = nodemailer.createTransport({
            host: 'smtp.gmail.com',
            port: 465,
            secure: true,
            auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS }
        });

        const mailOptions = {
            from: `"Paymu Security" <${process.env.EMAIL_USER}>`,
            to: user.email,
            subject: '🔐 KODE OTP: Perubahan Kata Sandi Merchant',
            text: `Halo ${user.username}, kode OTP otentikasi kata sandi Anda adalah: ${otp}. Berlaku selama 5 menit.`,
            html: `<!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
            </head>
            <body style="margin: 0; padding: 0; background-color: #f0f4f8; font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #111827;">
                <div style="padding: 30px 15px;">
                    
                    <div style="max-width: 420px; margin: 0 auto; background: #ffffff; border: 3px solid #111827; border-radius: 12px; padding: 25px; box-shadow: 5px 5px 0px #111827;">
                        
                        <div style="text-align: center; margin-bottom: 20px;">
                            <span style="display: inline-block; background: #2563eb; color: #ffffff; padding: 6px 14px; font-size: 14px; font-weight: 800; letter-spacing: 2px; text-transform: uppercase; border-radius: 6px;">
                                Keamanan Akun
                            </span>
                        </div>
                        
                        <p style="font-size: 14px; margin-bottom: 12px; line-height: 1.6;">
                            Halo <strong style="background: #fde047; padding: 2px 6px; border: 2px solid #111827; border-radius: 4px;">${user.username}</strong>,
                        </p>
                        
                        <p style="font-size: 13px; margin-bottom: 20px; line-height: 1.6; color: #4b5563;">
                            Sistem menerima permintaan untuk mengubah kata sandi akun Anda. Berikut adalah kode verifikasi OTP Anda:
                        </p>
                        
                        <div style="background: #fef08a; padding: 15px; border: 3px solid #111827; border-radius: 8px; box-shadow: 3px 3px 0px #111827; text-align: center; margin: 25px 0;">
                            <div style="font-size: 11px; font-weight: 800; text-transform: uppercase; margin-bottom: 6px; color: #4b5563;">
                                Kode OTP (Berlaku 5 Menit)
                            </div>
                            <div style="font-size: 28px; font-weight: 900; letter-spacing: 8px; font-family: monospace, monospace; color: #111827;">
                                ${otp}
                            </div>
                        </div>
                        
                        <div style="background: #fee2e2; border: 2px solid #ef4444; padding: 10px 12px; font-size: 12px; font-weight: 600; border-radius: 6px; margin-bottom: 5px; line-height: 1.5; color: #991b1b;">
                            <strong><em>Perhatian:</em></strong> Jangan pernah memberikan kode rahasia ini kepada pihak mana pun, termasuk admin kami.
                        </div>

                    </div>
                    
                    <div style="max-width: 420px; margin: 20px auto 0; text-align: center; font-size: 11px; font-weight: 600; color: #6b7280; line-height: 1.5;">
                        Pesan otomatis ini dihasilkan secara internal.<br>
                        Tautan valid untuk domain: <span style="color: #374151;">${dynamicDomain}</span>
                    </div>

                </div>
            </body>
            </html>`
        };

        await transporter.sendMail(mailOptions);
        res.json({ success: true, message: 'Kode OTP perubahan password berhasil dikirim ke email.' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: 'Gagal memproses pengiriman kode verifikasi OTP.' });
    }
});


// ==========================================
// D. REQUEST OTP: UNTUK HAPUS AKUN PERMANEN (NODEMAILER)
// ==========================================
app.post('/api/user/request-delete-otp', protect, async (req, res) => {
    try {
        const user = await User.findById(req.user._id);
        
        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        otpStore[user._id.toString() + '_del'] = {
            code: otp,
            expiresAt: Date.now() + 5 * 60 * 1000
        };

        // Menentukan Domain Dinamis
        const protocol = req.headers['x-forwarded-proto'] || req.protocol; 
        const host = req.get('host');
        const dynamicDomain = `${protocol}://${host}`;

        const transporter = nodemailer.createTransport({
            host: 'smtp.gmail.com',
            port: 465,
            secure: true,
            auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS }
        });

        const mailOptions = {
            from: `"Paymu Danger Alert" <${process.env.EMAIL_USER}>`,
            to: user.email,
            subject: '⚠️ PERINGATAN KRITIS: OTP Penghancuran Akun Merchant',
            text: `Halo ${user.username}, kode OTP PENGHANCURAN AKUN Anda adalah: ${otp}. Jika ini bukan Anda, segera abaikan!`,
            html: `<!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
            </head>
            <body style="margin: 0; padding: 0; background-color: #fef2f2; font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #111827;">
                <div style="padding: 30px 15px;">
                    
                    <div style="max-width: 420px; margin: 0 auto; background: #ffffff; border: 3px solid #ef4444; border-radius: 12px; padding: 25px; box-shadow: 5px 5px 0px #ef4444;">
                        
                        <div style="text-align: center; margin-bottom: 20px;">
                            <span style="display: inline-block; background: #ef4444; color: #ffffff; padding: 6px 14px; font-size: 14px; font-weight: 800; letter-spacing: 2px; text-transform: uppercase; border-radius: 6px; border: 2px solid #7f1d1d;">
                                ⚠️ Peringatan Final
                            </span>
                        </div>
                        
                        <p style="font-size: 14px; margin-bottom: 12px; line-height: 1.6;">
                            Halo <strong style="background: #fde047; padding: 2px 6px; border: 2px solid #111827; border-radius: 4px;">${user.username}</strong>,
                        </p>
                        
                        <p style="font-size: 13px; margin-bottom: 20px; line-height: 1.6; color: #4b5563;">
                            Sistem mendeteksi permintaan tindakan penutupan dan <strong>penghapusan akun secara permanen</strong>. Berikut adalah kode verifikasi OTP final Anda:
                        </p>
                        
                        <div style="background: #fef2f2; padding: 15px; border: 3px solid #ef4444; border-radius: 8px; box-shadow: 3px 3px 0px #ef4444; text-align: center; margin: 25px 0;">
                            <div style="font-size: 11px; font-weight: 800; text-transform: uppercase; margin-bottom: 6px; color: #b91c1c;">
                                KODE OTP FINAL (5 MENIT)
                            </div>
                            <div style="font-size: 28px; font-weight: 900; letter-spacing: 8px; font-family: monospace, monospace; color: #ef4444;">
                                ${otp}
                            </div>
                        </div>
                        
                        <div style="background: #111827; border: 2px solid #000; padding: 10px 12px; font-size: 12px; font-weight: 600; border-radius: 6px; margin-bottom: 5px; line-height: 1.5; color: #f87171;">
                            <strong><em>PERINGATAN ABSOLUT:</em></strong> Memasukkan kode ini akan menghapus seluruh sisa saldo, data integrasi merchant, e-wallet, dan histori transaksi selamanya tanpa bisa dipulihkan.
                        </div>

                    </div>
                    
                    <div style="max-width: 420px; margin: 20px auto 0; text-align: center; font-size: 11px; font-weight: 600; color: #991b1b; line-height: 1.5;">
                        Pesan otomatis ini dihasilkan secara internal.<br>
                        Tautan valid untuk domain: <span style="color: #7f1d1d;">${dynamicDomain}</span>
                    </div>

                </div>
            </body>
            </html>`
        };

        await transporter.sendMail(mailOptions);
        res.json({ success: true, message: 'Kode OTP pemusnahan akun berhasil dikirim ke email.' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Sistem gagal memproses pengiriman OTP penghancuran akun.' });
    }
});

// ==========================================
// ENDPOINT KHUSUS: PENGIRIMAN NOTIFIKASI TELEGRAM KE USER
// ==========================================
app.post('/api/notifications/telegram/transaction', async (req, res) => {
    try {
        const { trxId, status } = req.body;

        // PENGAMAN: Validasi Token Rahasia Sistem
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];
        if (token !== process.env.PAYHOOK_TOKEN) {
            return res.status(401).json({ success: false, message: 'Akses tidak sah ke sistem notifikasi.' });
        }

        if (!trxId || !status) {
            return res.status(400).json({ success: false, message: 'Parameter trxId dan status wajib disertakan.' });
        }

        // ATURAN BARU: Hanya jalankan notifikasi jika statusnya SUKSES
        if (status !== 'success') {
            return res.status(200).json({ success: true, message: 'Notifikasi dilewati. Hanya status SUCCESS yang dikirim ke user.' });
        }

        await connectDB();
        const trx = await Transaction.findOne({ trxId: trxId });
        if (!trx) {
            return res.status(404).json({ success: false, message: 'Data transaksi tidak ditemukan.' });
        }

        const user = await User.findById(trx.userId);

        // Cek apakah user memiliki ID di dalam whitelist Telegram
        if (!user || !user.telegramWhitelist || user.telegramWhitelist.length === 0) {
            return res.status(200).json({ success: true, message: 'Pengguna tidak memiliki daftar whitelist Telegram aktif.' });
        }

        const timeStr = new Date().toLocaleString("id-ID", { timeZone: "Asia/Jakarta" });

        // TAMPILAN NOTIFIKASI: Disamakan persis dengan rute update-status deposit
        const messageText = `
<b>✅ DEPOSIT BERHASIL</b>

<pre>
ID Trx     : ${trx.trxId}
---------------------------
Nominal    : Rp ${trx.amount.toLocaleString('id-ID')}
Kode Unik  : Rp ${trx.fee.toLocaleString('id-ID')}
Total      : Rp ${trx.total.toLocaleString('id-ID')}
---------------------------
Waktu      : ${timeStr} WIB
Status     : SUCCESS
</pre>
Saldo otomatis masuk ke akun merchant.`.trim();

        // KONFIGURASI TOMBOL: Disamakan dengan tombol rute admin
        const teleOptions = {
            reply_markup: {
                inline_keyboard: [
                    [
                        { text: '📢 Channel Paymu', url: 'https://t.me/channelpaymu' },
                        { text: '💬 CS Paymu', url: 'https://wa.me/6283136711869' }
                    ]
                ]
            }
        };

        // Eksekusi pengiriman ke semua ID dalam array whitelist pengguna
        const notificationPromises = user.telegramWhitelist.map(tgId => {
            // Kita inject chat_id dan reply_markup ke dalam helper function bawaan sistemmu
            return sendTelegramNotification(messageText, { chat_id: tgId, ...teleOptions }, 'HTML');
        });

        await Promise.all(notificationPromises);

        return res.status(200).json({ success: true, message: 'Notifikasi berhasil didistribusikan ke daftar whitelist pengguna.' });

    } catch (error) {
        console.error("Kesalahan Endpoint Notifikasi:", error.message);
        return res.status(500).json({ success: false, message: 'Terjadi kegagalan pada server notifikasi.' });
    }
});


// ==========================================
// ENDPOINT: MANAJEMEN API & TELEGRAM WHITELIST
// ==========================================

// 1. Matikan / Hidupkan Akses API Key (Toggle ON/OFF)
app.post('/api/user/toggle-apikey', protect, async (req, res) => {
    try {
        const { isApiActive } = req.body;
        
        // Cari user berdasarkan token login
        const user = await User.findById(req.user._id);
        if (!user) {
            return res.status(404).json({ success: false, message: 'User tidak ditemukan.' });
        }
        
        // Ubah status dan simpan ke database
        user.isApiActive = isApiActive;
        await user.save();
        
        res.json({ 
            success: true, 
            message: `API Key berhasil di${isApiActive ? 'aktifkan' : 'nonaktifkan'}!` 
        });
    } catch (err) { 
        console.error("Toggle API Error:", err);
        res.status(500).json({ success: false, message: 'Server gagal merubah status API.' }); 
    }
});

// 2. Tambah ID Webhook Telegram (Maks 3)
app.post('/api/user/whitelist/add', protect, async (req, res) => {
    try {
        const { telegramId } = req.body;
        if (!telegramId) return res.status(400).json({ success: false, message: 'ID Telegram wajib diisi.' });

        const user = await User.findById(req.user._id);
        
        if (user.telegramWhitelist.length >= 3) {
            return res.status(400).json({ success: false, message: 'Batas maksimal 3 ID Telegram tercapai.' });
        }
        if (user.telegramWhitelist.includes(telegramId)) {
            return res.status(400).json({ success: false, message: 'ID ini sudah ada di dalam daftar.' });
        }
        
        user.telegramWhitelist.push(telegramId);
        await user.save();
        
        res.json({ success: true, message: 'ID Telegram berhasil ditautkan.' });
    } catch (err) { 
        console.error("Add Whitelist Error:", err);
        res.status(500).json({ success: false, message: 'Sistem gagal menyimpan ID.' }); 
    }
});

// 3. Hapus ID Webhook Telegram
app.delete('/api/user/whitelist/remove', protect, async (req, res) => {
    try {
        const { telegramId } = req.body;
        if (!telegramId) return res.status(400).json({ success: false, message: 'ID Telegram wajib disertakan.' });

        const user = await User.findById(req.user._id);
        
        // Saring dan buang ID yang ingin dihapus
        user.telegramWhitelist = user.telegramWhitelist.filter(id => id !== telegramId);
        await user.save();
        
        res.json({ success: true, message: 'ID Telegram berhasil dihapus.' });
    } catch (err) { 
        console.error("Remove Whitelist Error:", err);
        res.status(500).json({ success: false, message: 'Sistem gagal menghapus ID.' }); 
    }
});


// ==========================================
// ENDPOINT: STATISTIK PUBLIK (UNTUK LANDING PAGE)
// ==========================================
app.get('/api/public/stats', async (req, res) => {
    try {
        await connectDB();
        
        // Hitung total member
        const totalUsers = await User.countDocuments({ role: 'member' });
        
        // Hitung total saldo member
        const balanceAgg = await User.aggregate([
            { $match: { role: 'member' } },
            { $group: { _id: null, totalBalance: { $sum: "$balance" } } }
        ]);
        const totalBalance = balanceAgg.length > 0 ? balanceAgg[0].totalBalance : 0;

        // Hitung total transaksi deposit/withdraw yang berstatus success
        const totalSuccessTrx = await Transaction.countDocuments({ 
            status: { $in: ['success', 'completed'] } 
        });

        res.json({ 
            success: true, 
            data: { totalUsers, totalBalance, totalSuccessTrx } 
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Gagal memuat statistik publik.' });
    }
});

// ==========================================
// ENDPOINT: BRIDGE CHECK REKENING (ANTI-CORS upstream)
// ==========================================
app.get('/api/user/check-rekening', protect, async (req, res) => {
    try {
        const { bank_code, account_number } = req.query;

        if (!bank_code || !account_number) {
            return res.status(400).json({ success: false, message: 'Parameter bank_code dan account_number wajib diisi.' });
        }

        // Tembak API Pihak Ketiga RumahOTP secara aman dari server-to-server
        const upstreamResponse = await axios.get('https://www.rumahotp.io/api/v1/h2h/check/rekening', {
            params: {
                bank_code: bank_code,
                account_number: account_number
            }
        });

        // Kembalikan data mentah hasil pengecekan langsung ke frontend kita
        return res.json(upstreamResponse.data);

    } catch (error) {
        console.error("Upstream Check Rekening Error:", error.message);
        return res.status(500).json({ 
            success: false, 
            message: 'Gagal terhubung dengan server verifikasi rekening inti.' 
        });
    }
});

app.get('/api/logos/:slug.svg', async (req, res) => {
    const slug = String(req.params.slug || '').replace(/[^a-z0-9-]/gi, '').toLowerCase();
    if (!slug) return res.status(400).send('Invalid slug');

    const sources = [
        `${FINLOGOS_CDN_BASE}/${slug}.svg`,
        `https://unpkg.com/idn-finlogos@2/dist/icons/${slug}.svg`
    ];

    for (const url of sources) {
        try {
            const upstream = await axios.get(url, { responseType: 'text', timeout: 5000 });
            let svg = String(upstream.data || '');

            // Wajib ada xmlns agar browser mau merender SVG di dalam <img>
            if (svg.includes('<svg') && !svg.includes('xmlns=')) {
                svg = svg.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
            }

            res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
            res.setHeader('Cache-Control', 'public, max-age=604800, s-maxage=604800');
            return res.send(svg);
        } catch (_) {}
    }

    return res.status(404).send('Logo not found');
});


app.get('/api/payment-channels', (req, res) => {
    res.json({
        success: true,
        cdnBase: FINLOGOS_CDN_BASE,
        ewallets: EWALLET_CHANNELS,
        banks: BANK_CHANNELS
    });
});

// ==========================================
// 6. ROUTING HALAMAN HTML (SINGLE FILE)
// ==========================================
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Member Area
app.get('/member/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'dashboard.html')));
app.get('/member/deposit', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'deposit.html')));
app.get('/member/mutasi', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'mutasi.html')));
app.get('/member/profile', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'profile.html')));
app.get('/member/pengaturan/rekening', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'rekening.html')));
app.get('/member/withdraw', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'withdraw.html')));
app.get('/member/keamanan-akun', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'keamanan-akun.html')));
app.get('/member/apikey-whitlist', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'apikey-whitelist.html')));
app.get('/member/documentaci', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'documentaci.html')));


// daftar dan login
app.get('/member/register', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'register.html')));
app.get('/member/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'login.html')));

// Admin Area
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'dashboard.html')));
app.get('/admin/settingweb', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'settingweb.html')));
app.get('/admin/riwayatwd', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'riwayatwd.html')));
app.get('/admin/setinformasi', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'setinformasi.html')));
app.get('/admin/kelolamember', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'kelolamember.html')));
app.get('/admin/totalsemuatrx', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'totalsemuatrx.html')));
app.get('/admin/admin-docs', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'admin-docs.html')));

// Route Dinamis untuk Payment Link (https://paymu.com/member/deposit/:trxId)
app.get('/member/deposit/:trxId', (req, res, next) => {
    const trxId = req.params.trxId;

    // Opsional: Cek jika parameter kosong atau mengarah ke sesuatu yang tidak valid
    if (!trxId || trxId === 'undefined') {
        return next();
    }

    // Render file payment.html dari dalam folder public/member/deposit/
    res.sendFile(path.join(__dirname, 'public', 'member', 'deposit', 'payment.html'));
});



const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Sistem Payment Gateway siap di port ${PORT}`));

module.exports = app;