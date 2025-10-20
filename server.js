// Import necessary packages
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { initializeApp, cert } = require('firebase-admin/app');
const { getFirestore } = require('firebase-admin/firestore');
require('dotenv').config(); // Use dotenv to manage environment variables

// --- CONFIGURATION ---
// Load Firebase service account credentials from environment variables
let serviceAccount;
try {
    if (!process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
        throw new Error('FIREBASE_SERVICE_ACCOUNT_BASE64 environment variable is not set.');
    }
    // Decode the base64 string to a JSON string
    const serviceAccountJson = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, 'base64').toString('utf-8');
    // Parse the JSON string into an object
    serviceAccount = JSON.parse(serviceAccountJson);
} catch (error) {
    console.error('\nFATAL ERROR: Could not parse Firebase service account credentials.');
    console.error('Please ensure the FIREBASE_SERVICE_ACCOUNT_BASE64 environment variable in your .env file is a valid Base64-encoded string of your service account JSON file.');
    console.error('Original Error:', error.message);
    console.error('\nStopping the server. Please fix the .env configuration and restart.\n');
    process.exit(1); // Exit the process with an error code
}

const JWT_SECRET = process.env.JWT_SECRET || 'your-default-super-secret-key-that-is-long';
const PORT = process.env.PORT || 3000;

// --- INITIALIZATION ---
// Initialize Express app
const app = express();

// CORS Configuration for Production
// This is a critical security update for deployment.
const whitelist = ['http://localhost:5500', 'http://127.0.0.1:5500']; // Add your local dev URLs
const productionUrl = process.env.FRONTEND_URL; // We will set this in the hosting environment
if (productionUrl) {
  whitelist.push(productionUrl);
}

const corsOptions = {
  origin: function (origin, callback) {
    if (whitelist.indexOf(origin) !== -1 || !origin) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  }
};

app.use(cors(corsOptions)); // Enable Cross-Origin Resource Sharing with options
app.use(express.json()); // Middleware to parse JSON bodies

// Initialize Firebase Admin SDK
initializeApp({
  credential: cert(serviceAccount)
});

// Get a reference to the Firestore database
const db = getFirestore();
const usersCollection = db.collection('users');
const transactionsCollection = db.collection('transactions');

// --- MIDDLEWARE ---
// Middleware to authenticate and protect routes
const authMiddleware = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (token == null) return res.sendStatus(401); // If no token, unauthorized

    jwt.verify(token, JWT_SECRET, async (err, payload) => {
        if (err) return res.status(403).json({ message: "Invalid token" }); // If token is invalid
        
        const userDoc = await usersCollection.doc(payload.userId).get();
        if (!userDoc.exists) {
            return res.status(404).json({ message: 'User not found' });
        }
        req.user = { id: userDoc.id, ...userDoc.data() }; // Attach user to the request object
        next();
    });
};

// Middleware to check if the user is an admin
const adminMiddleware = (req, res, next) => {
    if (req.user && req.user.role === 'admin') {
        next();
    } else {
        res.status(403).json({ message: 'Access denied. Admin role required.' });
    }
};

// --- ROUTES ---

// [GET] Root: Welcome message for API
app.get('/', (req, res) => {
    res.send('Dòng Vốn API Server is running!');
});


// === AUTHENTICATION ROUTES ===

// [POST] /api/auth/register: User registration
app.post('/api/auth/register', async (req, res) => {
    const { name, email, phone, password, role } = req.body;

    if (!name || !email || !password || !role) {
        return res.status(400).json({ message: 'Please provide all required fields.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters long.' });
    }

    try {
        const userSnapshot = await usersCollection.where('email', '==', email).get();
        if (!userSnapshot.empty) {
            return res.status(400).json({ message: 'Email already exists.' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        const newUser = {
            name,
            email,
            phone,
            passwordHash: hashedPassword,
            role,
            status: 'pending', // All new users need admin approval
            createdAt: new Date(),
            unlockedContacts: [],
            loanAmount: 0,
            collateral: { desc: '' },
            lendingLimit: 0,
            preferredRegion: ''
        };
        
        const docRef = await usersCollection.add(newUser);
        res.status(201).json({ message: 'User registered successfully. Waiting for approval.', userId: docRef.id });

    } catch (error) {
        console.error("Registration Error:", error);
        res.status(500).json({ message: 'Server error during registration.' });
    }
});


// [POST] /api/auth/login: User login
app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required.' });
    }

    try {
        const userSnapshot = await usersCollection.where('email', '==', email).get();
        if (userSnapshot.empty) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }

        const userDoc = userSnapshot.docs[0];
        const user = { id: userDoc.id, ...userDoc.data() };

        const isMatch = await bcrypt.compare(password, user.passwordHash);
        if (!isMatch) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        
        if (user.status !== 'approved' && user.role !== 'admin') {
            return res.status(403).json({ message: 'Account is pending approval.' });
        }
        
        // Create JWT
        const tokenPayload = { userId: user.id, role: user.role };
        const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '1d' }); // Token expires in 1 day

        // Don't send password hash to client
        delete user.passwordHash;

        res.json({ token, user });

    } catch (error) {
        console.error("Login Error:", error);
        res.status(500).json({ message: 'Server error during login.' });
    }
});

// [GET] /api/auth/me: Get the currently logged-in user's data
app.get('/api/auth/me', authMiddleware, (req, res) => {
    // req.user is populated by the authMiddleware
    const userProfile = { ...req.user };
    delete userProfile.passwordHash; // Ensure password hash is not sent
    res.json({ user: userProfile });
});


// === USER ROUTES ===

// [GET] /api/users: Get list of users (investors or borrowers)
app.get('/api/users', authMiddleware, async (req, res) => {
    const { role } = req.query; // e.g., /api/users?role=investor
    if (!role || (role !== 'investor' && role !== 'borrower')) {
        return res.status(400).json({ message: 'Valid role (investor or borrower) is required.' });
    }

    try {
        const snapshot = await usersCollection
            .where('role', '==', role)
            .where('status', '==', 'approved')
            .get();

        const users = snapshot.docs.map(doc => {
            const data = doc.data();
            // Important: Exclude sensitive information
            return {
                id: doc.id,
                name: data.name,
                phone: req.user.unlockedContacts.includes(doc.id) ? data.phone : null, // Only show phone if unlocked
                loanAmount: data.loanAmount,
                collateral: data.collateral,
                lendingLimit: data.lendingLimit,
                preferredRegion: data.preferredRegion
            };
        });

        res.json(users);
    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch users.' });
    }
});


// [GET] /api/users/:id Get a single user's public info
app.get('/api/users/:id', authMiddleware, async (req, res) => {
    try {
        const userDoc = await usersCollection.doc(req.params.id).get();
        if (!userDoc.exists) return res.status(404).json({ message: 'User not found' });
        
        const data = userDoc.data();
        // Return only non-sensitive public data
        const publicProfile = {
            id: userDoc.id,
            name: data.name,
            role: data.role,
            loanAmount: data.loanAmount,
            lendingLimit: data.lendingLimit,
        };
        res.json(publicProfile);

    } catch (error) {
         res.status(500).json({ message: 'Failed to fetch user profile.' });
    }
});


// [PUT] /api/users/:id/profile: Update user profile
app.put('/api/users/:id/profile', authMiddleware, async (req, res) => {
    // Ensure users can only update their own profile
    if (req.params.id !== req.user.id) {
        return res.status(403).json({ message: 'You can only update your own profile.' });
    }
    
    const { loanAmount, collateral, lendingLimit, preferredRegion } = req.body;
    const updateData = {};

    if (req.user.role === 'borrower') {
        if (loanAmount !== undefined) updateData.loanAmount = loanAmount;
        if (collateral !== undefined) updateData.collateral = collateral;
    } else if (req.user.role === 'investor') {
        if (lendingLimit !== undefined) updateData.lendingLimit = lendingLimit;
        if (preferredRegion !== undefined) updateData.preferredRegion = preferredRegion;
    }

    try {
        await usersCollection.doc(req.params.id).update(updateData);
        const updatedDoc = await usersCollection.doc(req.params.id).get();
        const updatedUser = { id: updatedDoc.id, ...updatedDoc.data() };
        delete updatedUser.passwordHash;

        res.json(updatedUser);
    } catch (error) {
        res.status(500).json({ message: 'Failed to update profile.' });
    }
});

// === TRANSACTION ROUTE ===

// [POST] /api/transactions: Process a payment to unlock a contact
app.post('/api/transactions', authMiddleware, async (req, res) => {
    const { targetUserId, fee } = req.body;
    const payerId = req.user.id;

    if (!targetUserId || !fee) {
        return res.status(400).json({ message: 'Target user ID and fee are required.' });
    }

    try {
        // Create transaction record
        await transactionsCollection.add({
            payerId,
            viewedId: targetUserId,
            amount: fee,
            date: new Date()
        });
        
        // Update the payer's unlockedContacts array
        const userRef = usersCollection.doc(payerId);
        const userDoc = await userRef.get();
        const userData = userDoc.data();

        const unlocked = userData.unlockedContacts || [];
        if (!unlocked.includes(targetUserId)) {
            unlocked.push(targetUserId);
        }
        await userRef.update({ unlockedContacts: unlocked });
        
        // Return updated user profile
        const updatedUserDoc = await userRef.get();
        const updatedUser = { id: updatedUserDoc.id, ...updatedUserDoc.data() };
        delete updatedUser.passwordHash;

        res.status(201).json({ message: 'Transaction successful.', user: updatedUser });

    } catch (error) {
        res.status(500).json({ message: 'Failed to process transaction.' });
    }
});


// === ADMIN ROUTES ===

// [GET] /api/admin/profiles: Get all non-admin profiles for approval
app.get('/api/admin/profiles', authMiddleware, adminMiddleware, async (req, res) => {
    try {
        const snapshot = await usersCollection.where('role', '!=', 'admin').get();
        const profiles = snapshot.docs.map(doc => {
            const data = doc.data();
            return {
                id: doc.id,
                name: data.name,
                email: data.email,
                role: data.role,
                status: data.status,
                createdAt: data.createdAt,
            };
        });
        res.json(profiles);
    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch profiles for approval.' });
    }
});

// [PUT] /api/admin/profiles/:id: Update a user's status (approve/reject)
app.put('/api/admin/profiles/:id', authMiddleware, adminMiddleware, async (req, res) => {
    const { status } = req.body;
    if (!status || (status !== 'approved' && status !== 'rejected')) {
        return res.status(400).json({ message: 'Invalid status provided.' });
    }
    try {
        await usersCollection.doc(req.params.id).update({ status });
        res.json({ message: `User status updated to ${status}.` });
    } catch (error) {
        res.status(500).json({ message: 'Failed to update user status.' });
    }
});


// --- START SERVER ---
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});


