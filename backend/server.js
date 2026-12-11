require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const mongoose = require('mongoose');
const net = require('net');
const Scan = require('./models/Scan'); 
const calculateRisk = require('./riskCalculator');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 5000;
const SHODAN_API_KEY = process.env.SHODAN_API_KEY;
let scanHistory = [];
let mongoConnected = false;

const isPrivateOrLocalIp = (ip) => {
    if (!net.isIP(ip)) return true;

    if (net.isIPv4(ip)) {
        const parts = ip.split('.').map(Number);
        return (
            parts[0] === 10 ||
            (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
            (parts[0] === 192 && parts[1] === 168) ||
            parts[0] === 127 ||
            parts[0] === 0 ||
            (parts[0] === 169 && parts[1] === 254)
        );
    }

    return (
        ip.toLowerCase().startsWith('fc') ||
        ip.toLowerCase().startsWith('fd') ||
        ip === '::1' ||
        ip.toLowerCase().startsWith('fe80:')
    );
};

if (process.env.MONGO_URI) {
    mongoose.connect(process.env.MONGO_URI)
        .then(() => {
            mongoConnected = true;
            console.log('Connected to MongoDB!');
        })
        .catch(err => console.error('MongoDB connection error:', err));
} else {
    console.warn('MONGO_URI is not configured. Using in-memory scan history.');
}

const saveScan = async (scanData) => {
    if (mongoConnected) {
        const newScan = new Scan(scanData);
        await newScan.save();
        return newScan;
    }

    const localScan = {
        _id: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
        ...scanData,
        scan_date: new Date()
    };
    scanHistory.unshift(localScan);
    scanHistory = scanHistory.slice(0, 100);
    return localScan;
};

// Ruta de scanare actualizată
app.get('/api/scan/:ip', async (req, res) => {
    // Extragem IP-ul aici pentru a-l avea disponibil atât în try, cât și în catch
    const { ip } = req.params; 

    if (!net.isIP(ip)) {
        return res.status(400).json({
            success: false,
            message: "Please enter a valid IPv4 or IPv6 address."
        });
    }

    if (isPrivateOrLocalIp(ip)) {
        return res.status(400).json({
            success: false,
            message: "This is a private/local IP address. Shodan only provides public internet exposure data."
        });
    }

    if (!SHODAN_API_KEY) {
        return res.status(503).json({
            success: false,
            message: "Shodan API key is not configured. Add SHODAN_API_KEY to the backend .env file."
        });
    }
    
    try {
        const response = await axios.get(`https://api.shodan.io/shodan/host/${ip}?key=${SHODAN_API_KEY}`);
        
        const vulns = response.data.vulns || [];
        const ports = response.data.ports || [];
        const riskAnalysis = calculateRisk(ports, vulns);

        const scanData = {
            ip: response.data.ip_str,
            organization: response.data.org,
            os: response.data.os,
            ports: ports,
            vulns: vulns,
            shodan_last_update: response.data.last_update,
            riskScore: riskAnalysis.score,
            riskLevel: riskAnalysis.level,
            recommendations: riskAnalysis.recommendations
        };

        // Save to the database
        const newScan = await saveScan(scanData);

        res.json({ success: true, data: newScan, message: "Scan saved successfully!" });
        
    } catch (error) {
        // Dacă Shodan returnează 404 (IP curat, fără porturi publice)
        if (error.response && error.response.status === 404) {
            console.log(`[INFO] IP ${ip} has no public exposure in the Shodan database.`);
            
            const cleanResult = {
                ip: ip,
                organization: "Not detected",
                os: "Not detected",
                ports: [],
                vulns: [],
                shodan_last_update: new Date(),
                riskScore: 0,
                riskLevel: "Secure",
                recommendations: ["The infrastructure does not appear in public Shodan scans. No exposed services detected."]
            };

            try {
                // Save the secure result to the database
                const newScan = await saveScan(cleanResult);
                return res.json({ success: true, data: newScan, message: "Infrastructure is secure." });
            } catch (dbErr) {
                console.error("Error saving the secure result:", dbErr.message);
                return res.status(500).json({ success: false, message: "Internal error while saving scan history." });
            }
        }

        
        console.error("Scan error:", error.message);
        res.status(500).json({ success: false, message: "Could not retrieve data from the Shodan server." });
    }
});

app.get('/api/history', async (req, res) => {
    if (!mongoConnected) {
        return res.json({ success: true, data: scanHistory });
    }

    try {
        const istoric = await Scan.find().sort({ scan_date: -1 });
        res.json({ success: true, data: istoric });
    } catch (error) {
        res.status(500).json({ success: false, message: "Could not retrieve scan history." });
    }
});

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});