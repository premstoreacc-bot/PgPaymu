const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const qrcode = require('qrcode');
const path = require('path');
const jwt = require('jsonwebtoken');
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
    password: { type: String, required: true },
    balance: { type: Number, default: 0 },
    role: { type: String, default: 'member' }, // 'member' atau 'admin'
    apiKey: { type: String, unique: true } // Kunci rahasia untuk API Gateway mereka
});
const User = mongoose.models.User || mongoose.model('User', userSchema);

const transactionSchema = new mongoose.Schema({
    trxId: { type: String, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    type: { type: String, enum: ['deposit', 'payment'] },
    amount: Number, // Nominal bersih
    fee: Number,    // Kode unik
    total: Number,  // Total tagihan (amount + fee)
    status: { type: String, default: 'pending' },
    createdAt: { type: Date, default: Date.now }
});
const Transaction = mongoose.models.Transaction || mongoose.model('Transaction', transactionSchema);

// ==========================================
// 3. FUNGSI GENERATE QRIS DINAMIS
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

app.post('/api/deposit/create', checkAuth, async (req, res) => {
    const { amount } = req.body; 

    if (!amount || amount < 1000) {
        return res.status(400).json({ success: false, message: "Minimal deposit Rp 1.000" });
    }

    try {
        const STATIC_QRIS = process.env.STATIC_QRIS; // Ambil dari Vercel Env
        if (!STATIC_QRIS) return res.status(500).json({ success: false, message: 'Sistem QRIS belum disetting' });

        // Generate Kode Unik 1 - 999
        const uniqueCode = Math.floor(Math.random() * 999) + 1; 
        const totalPay = amount + uniqueCode; 

        // Generate QRIS
        const dynamicQRISString = generateDynamicQRIS(STATIC_QRIS, totalPay);
        const qrImageBase64 = await qrcode.toDataURL(dynamicQRISString);
        const trxId = `PG-${Date.now()}`;

        await Transaction.create({
            trxId: trxId,
            userId: req.user._id, 
            type: 'deposit', 
            amount: amount, 
            fee: uniqueCode, 
            total: totalPay, 
            status: 'pending'
        });

        res.json({ 
            success: true, 
            trxId: trxId, 
            qr_string: dynamicQRISString, 
            qr_image: qrImageBase64, 
            total: totalPay 
        });

    } catch (err) { 
        res.status(500).json({ success: false, message: 'Gagal membuat deposit' }); 
    }
});

// ==========================================
// 5. ENDPOINT: WEBHOOK PAYHOOK
// ==========================================
app.post('/api/payment-webhook', async (req, res) => {
    try {
        await connectDB();
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];

        // Validasi Token dari Aplikasi PayHook
        if (token !== process.env.PAYHOOK_TOKEN) {
            return res.status(401).json({ error: 'Unauthorized' });
        }

        const { amount } = req.body; // Nominal mutasi masuk

        // Cari transaksi PENDING yang totalnya persis dengan uang masuk
        const trx = await Transaction.findOne({ total: amount, type: 'deposit', status: 'pending' });

        if (trx) {
            trx.status = 'success';
            await trx.save();

            const user = await User.findById(trx.userId);
            if (user) {
                user.balance += trx.amount; // Tambah saldo tanpa kode unik
                await user.save();
            }
            return res.status(200).json({ status: 'confirmed', message: 'Deposit otomatis sukses!' });
        } 

        return res.status(200).json({ status: 'no_match', message: 'Mutasi tidak cocok dengan antrean deposit manapun.' });
        
    } catch (error) {
        res.status(500).json({ error: 'Server Error' });
    }
});

// ==========================================
// 6. ROUTING HALAMAN HTML (SINGLE FILE)
// ==========================================
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Member Area
app.get('/member/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'dashboard.html')));
app.get('/member/deposit', (req, res) => res.sendFile(path.join(__dirname, 'public', 'member', 'deposit.html')));

// Admin Area
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin', 'dashboard.html')));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Sistem Payment Gateway siap di port ${PORT}`));
