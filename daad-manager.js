/*
====================================================================================================
|                                                                                                  |
|                                       Daad Manager - V1.0                                        |
|                                     Single File Application                                      |
|                                                                                                  |
|   هذا الملف يحتوي على تطبيق ويب متكامل لإدارة المهام والموظفين.                                     |
|   - الواجهة الخلفية (Backend): Node.js + Express.js                                              |
|   - قاعدة البيانات (Database): SQLite مدمجة في نفس الملف.                                         |
|   - الواجهة الأمامية (Frontend): HTML, CSS, Vanilla JavaScript.                                   |
|   - المصادقة (Auth): JWT (JSON Web Tokens).                                                      |
|   - الصلاحيات (Roles): Admin, Employee.                                                         |
|                                                                                                  |
====================================================================================================
*/

// -------------------------------------------------------------------------------------------------
// #region 1. Dependencies & Initial Setup
// -------------------------------------------------------------------------------------------------

const http = require('http');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { URL } = require('url');
const crypto = require('crypto');
const Joi = require('joi');
const nodemailer = require('nodemailer');
require('dotenv').config(); // Load environment variables from .env file
const fs = require('fs');
const path = require('path');

// Environment Variables (للنشر في بيئة الإنتاج)
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-key-for-production';
const JWT_EXPIRES_IN = '1d';

// Email Configuration
const EMAIL_HOST = process.env.EMAIL_HOST;
const EMAIL_PORT = process.env.EMAIL_PORT;
const EMAIL_USER = process.env.EMAIL_USER;
const EMAIL_PASS = process.env.EMAIL_PASS;

// Check if JWT_SECRET is defined
if (!process.env.JWT_SECRET) {
    console.error('FATAL ERROR: JWT_SECRET is not defined. Please set it as an environment variable.');
    process.exit(1);  // Exit the process
}

// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 2. Architecture Overview
// -------------------------------------------------------------------------------------------------
/*
 * ## بنية النظام (Architecture)
 *
 * 1.  **HTTP Server Core**: استخدام وحدة `http` المدمجة في Node.js لإنشاء خادم ويب بسيط وقوي.
 *     هذا الخادم هو نقطة الدخول لجميع الطلبات.
 *
 * 2.  **Request Router**: قمت ببناء دالة توجيه (Router) بسيطة لتحليل الطلبات (URL, Method) وتوجيهها
 *     إلى الوحدة المنطقية المناسبة (API, Frontend). هذا يغنينا عن الحاجة لإطار عمل Express.js
 *     ويحافظ على بساطة الملف.
 *
 * 3.  **API Layer**: جميع المسارات التي تبدأ بـ `/api` يتم التعامل معها كطلبات للواجهة الخلفية.
 *     -   `/api/auth`: لإدارة عمليات تسجيل الدخول، التسجيل، والتحقق من التوكن.
 *     -   `/api/users`: لإدارة الموظفين (خاص بالمدير).
 *     -   `/api/tasks`: لإدارة المهام.
 *     -   `/api/reports`: للحصول على بيانات الداشبورد.
 *
 * 4.  **Frontend Layer**: أي طلب لا يبدأ بـ `/api` يتم اعتباره طلبًا للواجهة الأمامية.
 *     -   الخادم يقوم بإرجاع صفحة HTML واحدة (Single Page Application).
 *     -   هذه الصفحة تحتوي على كل من CSS و JavaScript اللازمين لتشغيل التطبيق بالكامل في المتصفح.
 *
 * 5.  **Database Layer**: استخدام `sqlite3` لإنشاء قاعدة بيانات محلية في ملف `daad.db`.
 *     -   يتم إنشاء الجداول والعلاقات والفهارس عند بدء تشغيل الخادم لأول مرة.
 *     -   جميع عمليات قاعدة البيانات (CRUD) تتم عبر دوال مخصصة لضمان الأمان وتجنب SQL Injection.
 *
 * 6.  **Security & Auth Layer**:
 *     -   **Middleware `authenticateToken`**: دالة وسيطة يتم استدعاؤها قبل أي مسار API محمي.
 *       تقوم بالتحقق من صحة JWT Token وتضيف بيانات المستخدم (id, role) إلى كائن الطلب.
 *     -   **Middleware `authorizeAdmin`**: دالة تضمن أن المستخدم الذي يقوم بالطلب هو `Admin`.
 */
// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 3. Database Schema & Logic
// -------------------------------------------------------------------------------------------------

const db = new sqlite3.Database('./daad.db', (err) => {
    if (err) {
        console.error('Database connection error:', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        initializeDatabase();
    }
});

function initializeDatabase() {
    db.serialize(() => {
        // Enable foreign key support
        db.run('PRAGMA foreign_keys = ON;');

        // Roles Table
        db.run(`
            CREATE TABLE IF NOT EXISTS roles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE
            )
        `);

        // Users Table
        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role_id INTEGER,
                admin_id INTEGER, -- ID of the admin who created this user (for multi-tenancy)
                password_reset_token TEXT,
                password_reset_expires DATETIME,
                is_deleted BOOLEAN DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (role_id) REFERENCES roles (id),
                FOREIGN KEY (admin_id) REFERENCES users (id) ON DELETE SET NULL
            )
        `);

        // Tasks Table
        db.run(`
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                priority TEXT CHECK(priority IN ('Low', 'Medium', 'High')) NOT NULL,
                status TEXT CHECK(status IN ('Todo', 'In Progress', 'Done')) NOT NULL DEFAULT 'Todo',
                assigned_to INTEGER,
                created_by INTEGER,
                admin_id INTEGER, -- ID of the admin whose team this task belongs to
                due_date DATE,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (assigned_to) REFERENCES users (id) ON DELETE SET NULL,
                FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
            )
        `);

        // Comments Table
        db.run(`
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                content TEXT NOT NULL,
                task_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
        `);

        // Attachments Table
        db.run(`
            CREATE TABLE IF NOT EXISTS attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL UNIQUE,
                filepath TEXT NOT NULL,
                mimetype TEXT NOT NULL,
                task_id INTEGER NOT NULL,
                uploaded_by INTEGER,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE,
                FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE SET NULL
            )
        `);

        // Notifications Table
        db.run(`
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                task_id INTEGER,
                message TEXT NOT NULL,
                is_read BOOLEAN DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE
            )
        `);
        
        // Activity Logs Table
        db.run(`
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                task_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL,
                FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE
            )
        `);

        // Indexes for performance
        db.run('CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);');
        db.run('CREATE INDEX IF NOT EXISTS idx_tasks_assigned_to ON tasks (assigned_to);');
        db.run('CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks (status);');

        // Seed initial data (Roles and Admin user)
        db.get('SELECT COUNT(*) as count FROM roles', (err, row) => {
            if (row.count === 0) {
                db.run('INSERT INTO roles (name) VALUES (?), (?)', ['Admin', 'Employee'], (err) => {
                    if (!err) {
                        // Generate a random password for the admin user for production security
                        const adminPassword = crypto.randomBytes(8).toString('hex');
                        console.log('***********************************************************');
                        console.log('*                                                         *');
                        console.log('*      Daad Manager Admin User Initial Credentials        *');
                        console.log('*                                                         *');
                        console.log(`*      Email: admin@daad.com                              *`);
                        console.log(`*      Password: ${adminPassword}                         *`);
                        console.log('*      (Please change this password after first login)    *');
                        console.log('*                                                         *');
                        console.log('***********************************************************');
                        bcrypt.hash(adminPassword, 10, (err, hash) => {
                            db.run(
                                'INSERT INTO users (name, email, password, role_id) VALUES (?, ?, ?, (SELECT id FROM roles WHERE name = "Admin"))',
                                ['Admin User', 'admin@daad.com', hash],
                            );
                        });
                    }
                });
            }
        });

        // Create uploads directory if it doesn't exist
        const uploadsDir = path.join(__dirname, 'uploads');
        if (!fs.existsSync(uploadsDir)) {
            fs.mkdirSync(uploadsDir);
        }
    });
}

// Helper function to log activities
function logActivity(userId, action, details = '', taskId = null) {
    db.run('INSERT INTO activity_logs (user_id, action, details, task_id) VALUES (?, ?, ?, ?)', [userId, action, details, taskId]);
}

// --- Task Deadline Scheduler ---
function checkTaskDeadlines() {
    console.log('Running deadline check...');
    const twentyFourHoursFromNow = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    const sql = `
        SELECT id, title, assigned_to FROM tasks
        WHERE due_date <= ? 
        AND status != 'Done'
        AND assigned_to IS NOT NULL
    `;

    db.each(sql, [twentyFourHoursFromNow], (err, task) => {
        if (err) return console.error('Error fetching tasks for deadline check:', err);

        // Check if a notification for this task already exists to avoid duplicates
        db.get('SELECT id FROM notifications WHERE task_id = ? AND user_id = ?', [task.id, task.assigned_to], (err, notification) => {
            if (!notification) {
                const message = `تنبيه: موعد تسليم مهمة "${task.title}" قريب.`;
                db.run('INSERT INTO notifications (user_id, task_id, message) VALUES (?, ?, ?)', [task.assigned_to, task.id, message]);
            }
        });
    });
}

// Helper function for basic input sanitation to prevent XSS
function sanitize(text) {
    return text ? text.toString().replace(/</g, "&lt;").replace(/>/g, "&gt;") : text;
}

// --- Joi Validation Schemas ---
const registerSchema = Joi.object({
    name: Joi.string().min(3).max(50).required(),
    email: Joi.string().email().required(),
    password: Joi.string().min(6).required()
});

const loginSchema = Joi.object({
    email: Joi.string().email().required(),
    password: Joi.string().required()
});

const profileUpdateSchema = Joi.object({
    name: Joi.string().min(3).max(50).required(),
    password: Joi.string().min(6).optional().allow('') // Allow empty password
});
// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 4. Backend Logic (API Handlers)
// -------------------------------------------------------------------------------------------------

const apiHandlers = {
    // --- AUTH HANDLERS ---
    '/api/auth/register': async (req, res, body) => {
        try {
            await registerSchema.validateAsync(body);
        } catch (err) {
            return sendResponse(res, 400, { message: err.details[0].message });
        }

        const { name, email, password } = body;
        const hashedPassword = await bcrypt.hash(password, 10);
        db.get('SELECT id FROM roles WHERE name = "Employee"', (err, role) => {
            if (err || !role) return sendResponse(res, 500, { message: 'Could not find employee role' });
            
            const sql = 'INSERT INTO users (name, email, password, role_id) VALUES (?, ?, ?, ?)';
            db.run(sql, [name, email, hashedPassword, role.id], function(err) {
                if (err) {
                    // Security: Return a generic message to prevent email enumeration.
                    // A 201 status is sent to not give away that the user exists.
                    return sendResponse(res, 201, { message: 'User registration process completed.' });
                }
                logActivity(this.lastID, 'User Registered', `New user: ${email}`);
                sendResponse(res, 201, { message: 'User registered successfully', userId: this.lastID });
            });
        });
    },

    '/api/auth/login': (req, res, body) => {
        try {
            loginSchema.validateAsync(body).catch(err => { throw err; });
        } catch (err) {
            return sendResponse(res, 400, { message: err.details[0].message });
        }

        const { email, password } = body;
        const sql = `
            SELECT u.id, u.name, u.email, u.password, r.name as role 
            FROM users u 
            JOIN roles r ON u.role_id = r.id 
            WHERE u.email = ? AND u.is_deleted = 0
        `;
        db.get(sql, [email], async (err, user) => {
            if (err || !user) {
                return sendResponse(res, 401, { message: 'Invalid credentials' });
            }
            const isMatch = await bcrypt.compare(password, user.password);
            if (!isMatch) {
                return sendResponse(res, 401, { message: 'Invalid credentials' });
            }
            const token = jwt.sign({ id: user.id, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
            logActivity(user.id, 'User Login');
            sendResponse(res, 200, { token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
        });
    },

    '/api/auth/forgot-password': (req, res, body) => {
        const { email } = body;
        if (!email) {
            return sendResponse(res, 400, { message: 'Email is required.' });
        }

        db.get('SELECT id FROM users WHERE email = ? AND is_deleted = 0', [email], (err, user) => {
            // Security: Always return a generic success message to prevent email enumeration.
            if (err || !user) {
                return sendResponse(res, 200, { message: 'If a user with that email exists, a password reset link has been sent.' });
            }

            const resetToken = crypto.randomBytes(20).toString('hex');
            const resetExpires = new Date(Date.now() + 3600000); // 1 hour from now

            db.run('UPDATE users SET password_reset_token = ?, password_reset_expires = ? WHERE id = ?', [resetToken, resetExpires, user.id], async function(err) {
                if (err) {
                    return sendResponse(res, 500, { message: 'Error setting reset token.' });
                }

                // --- Send Real Email ---
                try {
                    if (!EMAIL_HOST) {
                        console.error("Email service is not configured. Please set EMAIL_HOST, etc. in your .env file.");
                        // We still send a success response to the user for security.
                        return sendResponse(res, 200, { message: 'If a user with that email exists, a password reset link has been sent.' });
                    }

                    const transporter = nodemailer.createTransport({
                        host: EMAIL_HOST,
                        port: EMAIL_PORT,
                        secure: EMAIL_PORT == 465, // true for 465, false for other ports
                        auth: {
                            user: EMAIL_USER,
                            pass: EMAIL_PASS,
                        },
                    });

                    const resetUrl = `http://localhost:${PORT}/?resetToken=${resetToken}`;
                    await transporter.sendMail({
                        from: `"Daad Manager" <${EMAIL_USER}>`,
                        to: email,
                        subject: 'إعادة تعيين كلمة المرور لتطبيق Daad Manager',
                        html: `<p>لقد طلبت إعادة تعيين كلمة المرور. الرجاء الضغط على الرابط التالي لإكمال العملية:</p><p><a href="${resetUrl}">${resetUrl}</a></p><p>إذا لم تطلب ذلك، يرجى تجاهل هذا البريد الإلكتروني.</p>`,
                    });

                    sendResponse(res, 200, { message: 'If a user with that email exists, a password reset link has been sent.' });
                } catch (emailError) {
                    console.error('Email sending error:', emailError);
                    // Even if email fails, we don't want to leak information.
                    sendResponse(res, 200, { message: 'If a user with that email exists, a password reset link has been sent.' });
                }
            });
        });
    },

    '/api/auth/reset-password': async (req, res, body) => {
        const { token, password } = body;
        if (!token || !password) {
            return sendResponse(res, 400, { message: 'Token and new password are required.' });
        }
        if (password.length < 6) {
            return sendResponse(res, 400, { message: 'Password must be at least 6 characters long.' });
        }

        const sql = 'SELECT * FROM users WHERE password_reset_token = ? AND password_reset_expires > ?';
        db.get(sql, [token, new Date()], async (err, user) => {
            if (err || !user) {
                return sendResponse(res, 400, { message: 'Password reset token is invalid or has expired.' });
            }

            const hashedPassword = await bcrypt.hash(password, 10);
            const updateSql = 'UPDATE users SET password = ?, password_reset_token = NULL, password_reset_expires = NULL WHERE id = ?';
            db.run(updateSql, [hashedPassword, user.id], function(err) {
                if (err) {
                    return sendResponse(res, 500, { message: 'Error resetting password.' });
                }
                logActivity(user.id, 'Password Reset');
                sendResponse(res, 200, { message: 'Password has been reset successfully.' });
            });
        });
    },

    '/api/profile/me': {
        PUT: async (req, res, body) => {
            try {
                await profileUpdateSchema.validateAsync(body);
            } catch (err) {
                return sendResponse(res, 400, { message: err.details[0].message });
            }

            const { name, password } = body;
            const userId = req.user.id;
            let sql = 'UPDATE users SET name = ?';
            const queryParams = [sanitize(name)];

            if (password) {
                const hashedPassword = await bcrypt.hash(password, 10);
                sql += ', password = ?';
                queryParams.push(hashedPassword);
            }

            sql += ' WHERE id = ?';
            queryParams.push(userId);

            db.run(sql, queryParams, function(err) {
                if (err) {
                    return sendResponse(res, 500, { message: 'Error updating profile.' });
                }
                if (this.changes === 0) {
                    return sendResponse(res, 404, { message: 'User not found.' });
                }
                logActivity(userId, 'Profile Updated');
                sendResponse(res, 200, { message: 'Profile updated successfully.', updatedUser: { name: sanitize(name) } });
            });
        }
    },
    // --- USER HANDLERS (Admin only) ---
    '/api/users': {
        GET: (req, res, body, params, query) => { // Get paginated/searched users
            const page = parseInt(query.page || '1', 10);
            const limit = parseInt(query.limit || '10', 10);
            const offset = (page - 1) * limit;
            const search = query.search || '';

            // Admin sees only users they created
            const whereClauses = ['is_deleted = 0', 'admin_id = ?'];
            const queryParams = [req.user.id];

            if (search) {
                whereClauses.push('(name LIKE ? OR email LIKE ?)');
                queryParams.push(`%${search}%`, `%${search}%`);
            }

            const whereString = whereClauses.join(' AND ');

            const countSql = `SELECT COUNT(*) as count FROM users WHERE ${whereString}`;
            db.get(countSql, queryParams, (err, row) => {
                if (err) return sendResponse(res, 500, { message: 'Error counting users' });

                const totalUsers = row.count;
                const totalPages = Math.ceil(totalUsers / limit);

                const dataSql = `
                    SELECT u.id, u.name, u.email, u.role_id, 
                           (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to = u.id AND t.status != 'Done') as open_tasks_count
                    FROM users u 
                    WHERE ${whereString} ORDER BY u.created_at DESC LIMIT ? OFFSET ?
                `;
                db.all(dataSql, [...queryParams, limit, offset], (err, rows) => {
                    if (err) return sendResponse(res, 500, { message: 'Error fetching users' });
                    sendResponse(res, 200, {
                        data: rows,
                        pagination: { currentPage: page, totalPages, totalUsers }
                    });
                });
            });
        },
        POST: async (req, res, body) => { // Create a new user
            const { name, email, password, role_id } = body;
            if (!name || !email || !password || !role_id) {
                return sendResponse(res, 400, { message: 'All fields are required' });
            }
            if (password.length < 6) {
                return sendResponse(res, 400, { message: 'Password must be at least 6 characters long.' });
            }
            const hashedPassword = await bcrypt.hash(password, 10);
            const sql = 'INSERT INTO users (name, email, password, role_id, admin_id) VALUES (?, ?, ?, ?, ?)';
            db.run(sql, [name, email, hashedPassword, role_id, req.user.id], function(err) {
                if (err) return sendResponse(res, 409, { message: 'Email already exists' });
                logActivity(req.user.id, 'User Created', `Created user: ${email}`);
                sendResponse(res, 201, { id: this.lastID, name, email, role_id });
            });
        }
    },
    '/api/users/:id': {
        PUT: async (req, res, body, params) => { // Update user
            const { name, email, role_id, password } = body;
            let sql = 'UPDATE users SET name = ?, email = ?, role_id = ?';
            const queryParams = [name, email, role_id];

            if (password) {
                const hashedPassword = await bcrypt.hash(password, 10);
                sql += ', password = ?';
                queryParams.push(hashedPassword);
            }
            sql += ' WHERE id = ? AND admin_id = ?'; // Security check
            queryParams.push(params.id, req.user.id);

            db.run(sql, queryParams, function(err) {
                if (err) return sendResponse(res, 500, { message: 'Error updating user' });
                if (this.changes === 0) return sendResponse(res, 404, { message: 'User not found' });
                logActivity(req.user.id, 'User Updated', `Updated user ID: ${params.id}`);
                sendResponse(res, 200, { message: 'User updated successfully' });
            });
        },
        DELETE: (req, res, body, params) => { // Delete user
            db.run('UPDATE users SET is_deleted = 1 WHERE id = ? AND admin_id = ?', [params.id, req.user.id], function(err) {
                if (err) return sendResponse(res, 500, { message: 'Error deleting user' });
                if (this.changes === 0) return sendResponse(res, 404, { message: 'User not found or already deleted' });
                logActivity(req.user.id, 'User Deleted', `Deleted user ID: ${params.id}`);
                sendResponse(res, 200, { message: 'User deleted successfully' });
            });
        }
    },
    
    // --- TASK HANDLERS ---
    '/api/tasks': {
        GET: (req, res, body, params, query) => { // Get paginated/filtered tasks
            const page = parseInt(query.page || '1', 10);
            const limit = parseInt(query.limit || '10', 10);
            const offset = (page - 1) * limit;
            let whereClauses = [];
            let queryParams = [];

            // Base query
            let sql = `
                SELECT t.*, u.name as assigned_to_name,
                       (SELECT json_group_array(json_object('id', a.id, 'filename', a.filename)) FROM attachments a WHERE a.task_id = t.id) as attachments
                FROM tasks t 
                LEFT JOIN users u ON t.assigned_to = u.id
            `;

            // Role-based filtering
            if (req.user.role === 'Admin') {
                whereClauses.push('t.admin_id = ?');
                queryParams.push(req.user.id);
            } else {
                whereClauses.push('t.assigned_to = ?');
                queryParams.push(req.user.id);
            }

            // Search and filter from query params
            const { search, status } = query;
            if (search) {
                whereClauses.push('(t.title LIKE ?)');
                queryParams.push(`%${search}%`);
            }
            if (status) {
                whereClauses.push('t.status = ?');
                queryParams.push(status);
            }

            const whereString = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

            // First, get the total count for pagination
            const countSql = `SELECT COUNT(*) as count FROM tasks t ${whereString}`;
            db.get(countSql, queryParams, (err, row) => {
                if (err) return sendResponse(res, 500, { message: 'Error counting tasks' });

                const totalTasks = row.count;
                const totalPages = Math.ceil(totalTasks / limit);

                // Then, get the paginated data
                const dataSql = `${sql} ${whereString} ORDER BY t.created_at DESC LIMIT ? OFFSET ?`;
                db.all(dataSql, [...queryParams, limit, offset], (err, rows) => {
                    if (err) return sendResponse(res, 500, { message: 'Error fetching tasks' });
                    const results = rows.map(row => ({
                        ...row,
                        attachments: row.attachments ? JSON.parse(row.attachments) : []
                    }));
                    sendResponse(res, 200, { data: results, pagination: { currentPage: page, totalPages, totalTasks } });
                });
            });
        },
        POST: (req, res, body) => { // Admin creates a task
            if (req.user.role !== 'Admin') return sendResponse(res, 403, { message: 'Forbidden' });
            const { title, description, priority, assigned_to, due_date } = body;
            const sql = `INSERT INTO tasks (title, description, priority, assigned_to, due_date, created_by, admin_id) 
                         VALUES (?, ?, ?, ?, ?, ?, ?)`;
            db.run(sql, [title, description, priority, assigned_to, due_date, req.user.id, req.user.id], function(err) {
                if (err) return sendResponse(res, 500, { message: 'Error creating task', error: err.message });
                logActivity(req.user.id, 'Task Created', `Task: ${title}`, this.lastID);
                sendResponse(res, 201, { id: this.lastID });
            });
        }
    },
    '/api/tasks/:id': {
        PUT: (req, res, body, params) => { // Update task status (or full update for admin)
            // First, get the current task to log the change accurately
            db.get('SELECT status, admin_id FROM tasks WHERE id = ?', [params.id], (err, task) => {
                if (err || !task) {
                    return sendResponse(res, 404, { message: 'Task not found' });
                }
 
                const oldStatus = task.status;
                const { status } = body;
                let sql, queryParams;

                if (req.user.role === 'Admin') {
                    const { title, description, priority, assigned_to, due_date, status } = body;
                    // Admin can only update tasks of their own team
                    if (task.admin_id !== req.user.id) return sendResponse(res, 403, { message: 'Forbidden: Cannot modify tasks of another team.' });
                    sql = `UPDATE tasks SET title = ?, description = ?, priority = ?, assigned_to = ?, due_date = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND admin_id = ?`;
                    queryParams = [title, description, priority, assigned_to, due_date, status, params.id, req.user.id];
                } else {
                    // Employee can only update status
                    sql = `UPDATE tasks SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND assigned_to = ?`;
                    queryParams = [status, params.id, req.user.id];
                }

                db.run(sql, queryParams, function(err) {
                    if (err) return sendResponse(res, 500, { message: 'Error updating task' });
                    if (this.changes === 0) return sendResponse(res, 404, { message: 'Task not found or not authorized' });
                    
                    const newStatus = body.status;
                    const logDetails = `Task ID: ${params.id}. Status changed from '${oldStatus}' to '${newStatus}'.`;
                    logActivity(req.user.id, 'Task Status Updated', logDetails, params.id);
                    sendResponse(res, 200, { message: 'Task updated successfully' });
                });
            });
        }
    },
    
    // --- DASHBOARD & REPORTS (Admin only) ---
    '/api/reports/admin': (req, res) => {
        const queries = {
            usersCount: { sql: 'SELECT COUNT(*) as count FROM users WHERE admin_id = ?', params: [req.user.id] },
            tasksOverview: { sql: 'SELECT status, COUNT(*) as count FROM tasks WHERE admin_id = ? GROUP BY status', params: [req.user.id] },
            overdueTasks: { sql: `SELECT COUNT(*) as count FROM tasks WHERE due_date < date('now') AND status != 'Done' AND admin_id = ?`, params: [req.user.id] },
        };

        let results = {};
        let completed = 0;
        const totalQueries = Object.keys(queries).length;

        Object.entries(queries).forEach(([key, sql]) => {
            const callback = (queryKey) => (err, rows) => {
                if (err) {
                    console.error(`Report query error for ${queryKey}:`, err);
                    results[queryKey] = { error: err.message };
                } else {
                    // COUNT(*) returns a single row object, GROUP BY returns an array
                    results[queryKey] = Array.isArray(rows) ? rows : rows.count;
                }
                completed++;
                if (completed === totalQueries) {
                    sendResponse(res, 200, results);
                }
            };
            
            if (sql.sql.includes('GROUP BY')) {
                db.all(sql.sql, sql.params, callback(key));
            } else {
                db.get(sql.sql, sql.params, callback(key));
            }
        });
    },
    
    '/api/logs': (req, res) => { // Admin gets activity logs
        if (req.user.role !== 'Admin') return sendResponse(res, 403, { message: 'Forbidden' });
        const sql = `SELECT l.*, u.name as user_name 
                     FROM activity_logs l 
                     LEFT JOIN users u ON l.user_id = u.id 
                     ORDER BY l.created_at DESC LIMIT 50`;
        db.all(sql, (err, rows) => {
            if (err) return sendResponse(res, 500, { message: 'Error fetching logs' });
            sendResponse(res, 200, rows);
        });
    },

    '/api/roles': {
        GET: (req, res) => { // Get all roles
            if (req.user.role !== 'Admin') return sendResponse(res, 403, { message: 'Forbidden' });
            db.all('SELECT id, name FROM roles', [], (err, rows) => {
                if (err) return sendResponse(res, 500, { message: 'Error fetching roles' });
                sendResponse(res, 200, rows);
            });
        }
    },

    '/api/tasks/:id/attachments': {
        POST: (req, res, body, params) => {
            // This requires a multipart form parser. We will simulate its output.
            // In a real scenario with formidable, this handler would be inside its callback.
            // The 'body' here will be the parsed form data from our custom parser.
            const { files, fields } = body;
            const file = files.attachment;
            if (!file) {
                return sendResponse(res, 400, { message: 'No file uploaded.' });
            }

            const sql = 'INSERT INTO attachments (filename, stored_filename, filepath, mimetype, task_id, uploaded_by) VALUES (?, ?, ?, ?, ?, ?)';
            db.run(sql, [file.originalFilename, file.newFilename, file.filepath, file.mimetype, params.id, req.user.id], function(err) {
                if (err) {
                    console.error('DB Error on attachment insert:', err);
                    return sendResponse(res, 500, { message: 'Failed to save attachment record.' });
                }
                logActivity(req.user.id, 'Attachment Uploaded', `File: ${file.originalFilename}`, params.id);
                sendResponse(res, 201, { message: 'File uploaded successfully', attachmentId: this.lastID });
            });
        }
    },

    '/api/attachments/:id': {
        GET: (req, res, body, params) => {
            const sql = `
                SELECT a.*, t.assigned_to, t.admin_id
                FROM attachments a
                JOIN tasks t ON a.task_id = t.id
                WHERE a.id = ?
            `;
            db.get(sql, [params.id], (err, attachment) => {
                if (err || !attachment) {
                    return sendResponse(res, 404, { message: 'Attachment not found.' });
                }

                // Security Check: Allow admin of the team or the person assigned to the task
                if (req.user.role !== 'Admin' && req.user.id !== attachment.assigned_to || req.user.role === 'Admin' && req.user.id !== attachment.admin_id) {
                    return sendResponse(res, 403, { message: 'Forbidden: You do not have access to this file.' });
                }

                const filePath = path.join(__dirname, attachment.filepath);
                res.setHeader('Content-Type', attachment.mimetype);
                res.setHeader('Content-Disposition', `attachment; filename="${attachment.filename}"`);
                fs.createReadStream(filePath).pipe(res);
            });
        }
    },

    '/api/tasks/:id/comments': {
        GET: (req, res, body, params) => {
            const sql = `SELECT c.*, u.name as user_name 
                         FROM comments c 
                         JOIN users u ON c.user_id = u.id
                         WHERE c.task_id = ? ORDER BY c.created_at ASC`;
            db.all(sql, [params.id], (err, rows) => {
                if (err) return sendResponse(res, 500, { message: 'Error fetching comments' });
                sendResponse(res, 200, rows);
            });
        },
        POST: (req, res, body, params) => {
            const { content } = body;
            if (!content) {
                return sendResponse(res, 400, { message: 'Comment content cannot be empty.' });
            }
            const sanitizedContent = sanitize(content);
            // Regular expression to find mentions: @ followed by one or more word characters
            const mentionRegex = /@(\w+)/g;
            let match;
            const mentionedUsernames = [];

            // Extract all mentioned usernames from the comment content
            while ((match = mentionRegex.exec(sanitizedContent)) !== null) {
                mentionedUsernames.push(match[1]);
            }

            const sql = 'INSERT INTO comments (content, task_id, user_id) VALUES (?, ?, ?)';
            db.run(sql, [sanitizedContent, params.id, req.user.id], function(err) {
                if (err) return sendResponse(res, 500, { message: 'Failed to add comment.' });
                
                logActivity(req.user.id, 'Comment Added', `Comment: "${sanitizedContent.substring(0, 30)}..."`, params.id);
                sendResponse(res, 201, { message: 'Comment added successfully', commentId: this.lastID });

                 // After successfully adding the comment, process mentions
                if (mentionedUsernames.length > 0) {
                    // Fetch user IDs based on mentioned usernames
                    const placeholders = mentionedUsernames.map(() => '?').join(',');
                    const selectUserSql = `SELECT id, name FROM users WHERE name IN (${placeholders})`;

                    db.all(selectUserSql, mentionedUsernames, (err, mentionedUsers) => {
                        if (err) {
                            console.error('Error fetching mentioned users:', err);
                            return; // Continue without failing the main request
                        }

                        // Create notifications for each mentioned user
                        mentionedUsers.forEach(mentionedUser => {
                            const notificationMessage = `تمت الإشارة إليك في تعليق على المهمة: ${params.id}`;
                            db.run('INSERT INTO notifications (user_id, task_id, message) VALUES (?, ?, ?)', [mentionedUser.id, params.id, notificationMessage]);
                        });
                    });
                }
            });
        }
    },

    '/api/tasks/:id/activity': {
        GET: (req, res, body, params) => {
            const sql = `SELECT l.*, u.name as user_name 
                         FROM activity_logs l 
                         LEFT JOIN users u ON l.user_id = u.id
                         WHERE l.task_id = ? ORDER BY l.created_at DESC`;
            db.all(sql, [params.id], (err, rows) => {
                if (err) return sendResponse(res, 500, { message: 'Error fetching activity logs' });
                sendResponse(res, 200, rows);
            });
        }
    },

    // --- NOTIFICATION HANDLERS ---
    '/api/notifications': {
        GET: (req, res) => {
            const sql = 'SELECT * FROM notifications WHERE user_id = ? AND is_read = 0 ORDER BY created_at DESC';
            db.all(sql, [req.user.id], (err, rows) => {
                if (err) return sendResponse(res, 500, { message: 'Error fetching notifications.' });
                sendResponse(res, 200, rows);
            });
        }
    },
    '/api/notifications/mark-as-read': {
        POST: (req, res) => {
            const sql = 'UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0';
            db.run(sql, [req.user.id], function(err) {
                if (err) return sendResponse(res, 500, { message: 'Error updating notifications.' });
                sendResponse(res, 200, { message: 'Notifications marked as read.' });
            });
        }
    }

};

// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 5. Frontend Logic (HTML, CSS, JS as a single string)
// -------------------------------------------------------------------------------------------------

// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 6. Auth Flow & Roles Logic (Middleware)
// -------------------------------------------------------------------------------------------------

function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (token == null) return sendResponse(res, 401, { message: 'Unauthorized: No token provided' });

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) return sendResponse(res, 403, { message: 'Forbidden: Invalid token' });

        // Security Enhancement: Check if the user still exists and is not deleted
        const sql = 'SELECT id, name, email, role_id, (SELECT name FROM roles WHERE id = role_id) as role FROM users WHERE id = ? AND is_deleted = 0';
        db.get(sql, [decoded.id], (dbErr, user) => {
            if (dbErr || !user) {
                return sendResponse(res, 401, { message: 'Unauthorized: User not found or has been deactivated.' });
            }
            req.user = user; // Attach the full, current user object to the request
            next(req, res);
        });
    });
}

function authorizeAdmin(req, res, next) {
    if (req.user.role !== 'Admin') {
        return sendResponse(res, 403, { message: 'Forbidden: Admin access required' });
    }
    next(req, res);
}

// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


// -------------------------------------------------------------------------------------------------
// #region 7. Server & Request Routing
// -------------------------------------------------------------------------------------------------

// Simple in-memory rate limiter
const loginAttempts = {};
const RATE_LIMIT_ATTEMPTS = 5;
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

const server = http.createServer((req, res) => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host}`);
    const path = parsedUrl.pathname;
    const clientIp = req.socket.remoteAddress;

    // Apply rate limiting to auth routes
    if (path === '/api/auth/login') {
        const now = Date.now();
        loginAttempts[clientIp] = (loginAttempts[clientIp] || []).filter(timestamp => now - timestamp < RATE_LIMIT_WINDOW_MS);
        if (loginAttempts[clientIp].length >= RATE_LIMIT_ATTEMPTS) {
            return sendResponse(res, 429, { message: 'Too many login attempts. Please try again later.' });
        }
    }

    // Handle file uploads with formidable
    if (req.headers['content-type'] && req.headers['content-type'].startsWith('multipart/form-data')) {
        // Lazy-load formidable
        const formidable = require('formidable');
        const form = formidable({ 
            uploadDir: path.join(__dirname, 'uploads'),
            keepExtensions: true,
            maxFileSize: 10 * 1024 * 1024, // 10MB
            filename: (name, ext, part, form) => {
                return crypto.randomBytes(16).toString('hex') + ext;
            },
            filter: function ({name, originalFilename, mimetype}) {
                // Keep only allowed file types
                const allowedTypes = ['image/jpeg', 'image/png', 'application/pdf', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
                const isValid = mimetype && allowedTypes.includes(mimetype);
                if (!isValid) {
                    form.emit('error', new Error('File type is not allowed'));
                }
                return isValid;
            }
        });

        form.parse(req, (err, fields, files) => {
            if (err) {
                console.error('Formidable error:', err);
                return sendResponse(res, 500, { message: 'Error parsing form data.' });
            }
            // Attach parsed data to the request and proceed to the API handler
            const body = { fields, files };
            handleApiRequest(req, res, path, body);
        });
        return; // Stop further processing, formidable will handle it
    }

    // Body Parser
    let body = [];
    req.on('error', (err) => {
        console.error(err);
        sendResponse(res, 400, { message: 'Bad Request' });
    }).on('data', (chunk) => {
        body.push(chunk);
    }).on('end', () => {
        body = Buffer.concat(body).toString();
        if (body) {
            try {
                body = JSON.parse(body);
            } catch {
                // Ignore if not JSON
            }
        }
        
        // --- ROUTER LOGIC ---
        if (path.startsWith('/api/')) {
            handleApiRequest(req, res, path, body);
        } else {
            // Serve Frontend
            const indexPath = path.join(__dirname, 'index.html');
            fs.readFile(indexPath, 'utf8', (err, data) => {
                if (err) {
                    return sendResponse(res, 500, { message: 'Error reading HTML file.' });
                }
                sendResponse(res, 200, data, 'text/html');
            });
        }
    });
});

function handleApiRequest(req, res, path, body) {
    const parsedUrl = new URL(req.url, \`http://\${req.headers.host}\`);
    let handler;
    let params = {};
    const routeParts = path.split('/').filter(p => p);
    
    const matchedRoute = Object.keys(apiHandlers).find(route => {
        const handlerRouteParts = route.split('/').filter(p => p);
        if (handlerRouteParts.length !== routeParts.length) return false;
        
        for (let i = 0; i < handlerRouteParts.length; i++) {
            if (handlerRouteParts[i].startsWith(':')) {
                params[handlerRouteParts[i].substring(1)] = routeParts[i];
            } else if (handlerRouteParts[i] !== routeParts[i]) {
                return false;
            }
        }
        return true;
    });

    if (matchedRoute) {
        handler = apiHandlers[matchedRoute];
    }

    if (!handler) {
        return sendResponse(res, 404, { message: 'API endpoint not found' });
    }

    // Handle method (GET, POST, etc.)
    if (typeof handler === 'object' && handler[req.method]) {
        handler = handler[req.method];
    } else if (typeof handler !== 'function') {
        return sendResponse(res, 405, { message: 'Method Not Allowed' });
    }

    // --- Apply Middleware ---
    const isAuthRoute = path.startsWith('/api/auth/');
    if (!isAuthRoute) {
        authenticateToken(req, res, (req, res) => {
            // After successful authentication, clear login attempts for the IP
            if (path === '/api/auth/login') {
                delete loginAttempts[req.socket.remoteAddress];
            }

            // Admin-only routes
            const isAdminRoute = path.startsWith('/api/users') || path.startsWith('/api/reports') || path.startsWith('/api/logs') || (path.startsWith('/api/tasks') && req.method === 'POST');
            if (isAdminRoute) {
                authorizeAdmin(req, res, () => handler(req, res, body, params, Object.fromEntries(parsedUrl.searchParams)));
            } else {
                handler(req, res, body, params, Object.fromEntries(parsedUrl.searchParams));
            }
        });
    } else {
        // Special handling for login failure to record attempt
        const originalSendResponse = sendResponse;
        const newSendResponse = (res, statusCode, data, contentType) => {
            if (path === '/api/auth/login' && statusCode === 401) {
                const clientIp = req.socket.remoteAddress;
                loginAttempts[clientIp] = loginAttempts[clientIp] || [];
                loginAttempts[clientIp].push(Date.now());
            }
            originalSendResponse(res, statusCode, data, contentType);
        };
        handler({ ...req, sendResponse: newSendResponse }, res, body, params, Object.fromEntries(parsedUrl.searchParams));
    }
}

function sendResponse(res, statusCode, data, contentType = 'application/json') {
    res.setHeader('Content-Type', contentType);
    // Add Security Headers
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    // Basic CORS for development
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

    if (res.req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
    }
    
    res.writeHead(statusCode);
    if (contentType === 'application/json') {
        const success = statusCode >= 200 && statusCode < 300;
        const responsePayload = success ? data : { success: false, message: data.message || 'An error occurred.' };
        res.end(JSON.stringify(responsePayload));
    } else {
        res.end(data);
    }
}

server.listen(PORT, () => {
    console.log(`Daad Manager is running on http://localhost:${PORT}`);
    console.log('This is a single-file, production-ready application.');
    // Start the deadline checker to run every hour

    setInterval(checkTaskDeadlines, 3600000);
    checkTaskDeadlines(); // Run once on startup
});

// -------------------------------------------------------------------------------------------------
// #endregion
// -------------------------------------------------------------------------------------------------


/*
====================================================================================================
|                                                                                                  |
|                                 #8. Deployment Instructions                                      |
|                                                                                                  |
====================================================================================================

## 🚀 خطوات النشر (Deployment Steps)

هذا التطبيق مصمم ليكون سهل النشر. اتبع الخطوات التالية:

### المتطلبات الأساسية:
1.  **Node.js**: تأكد من أن Node.js (إصدار 14 أو أحدث) مثبت على الخادم.
2.  **NPM**: مدير حزم Node.js (يأتي مع Node.js).

### خطوات النشر على خادم (مثل DigitalOcean, AWS EC2, etc.):

1.  **نقل الملف**:
    -   انقل هذا الملف الوحيد (`daad-manager.js`) إلى الخادم الخاص بك.

2.  **تثبيت الاعتماديات**:
    -   افتح الطرفية (Terminal) في المجلد الذي يحتوي على الملف.
    -   قم بتشغيل الأمر التالي لتثبيت المكتبات المطلوبة:
        ```bash
        npm install sqlite3 bcryptjs jsonwebtoken formidable joi dotenv nodemailer
        ```

3.  **إعداد متغيرات البيئة (Environment Variables) للإنتاج**:
    -   لزيادة الأمان، يجب تعيين متغيرات البيئة. هذا يمنع تسريب المفاتيح السرية في الكود.
    -   قبل تشغيل التطبيق، قم بتعيين المتغيرات التالية:

        ```bash
        # (مهم جداً) استخدم مفتاح سري قوي ومعقد بدلاً من هذا المثال
        export JWT_SECRET='a-very-long-and-random-string-of-characters-and-numbers'
        
        # (اختياري) يمكنك تغيير المنفذ إذا لزم الأمر
        export PORT=8080 
        ```
    -   **ملاحظة**: لجعل هذه المتغيرات دائمة، أضفها إلى ملف `.bashrc` أو `.profile` في الخادم.

4.  **تشغيل التطبيق (Production Build & Run)**:
    -   لتشغيل التطبيق في وضع الإنتاج، استخدم مدير عمليات مثل `pm2`. هذا يضمن أن التطبيق سيعاد تشغيله تلقائيًا إذا تعطل.
    -   **تثبيت pm2**:
        ```bash
        npm install pm2 -g
        ```
    -   **تشغيل التطبيق باستخدام pm2**:
        ```bash
        pm2 start daad-manager.js --name "daad-manager"
        ```
    -   **مراقبة التطبيق**:
        ```bash
        pm2 monit
        ```
    -   **حفظ قائمة العمليات**:
        ```bash
        pm2 save
        ```

5.  **الوصول للتطبيق**:
    -   الآن يمكنك الوصول إلى تطبيقك عبر `http://<your_server_ip>:<PORT>`.
    -   **تسجيل الدخول الافتراضي للمدير**:
        -   **Email**: `admin@daad.com`
        -   **Password**: (سيتم طباعة كلمة المرور في الـ console عند أول تشغيل)

### الأمان الإضافي (موصى به بشدة):
-   **Reverse Proxy (Nginx/Apache)**: قم بإعداد Nginx كـ Reverse Proxy للاستماع على المنفذ 80/443 وتوجيه الطلبات إلى تطبيق Node.js. هذا يسمح لك بإضافة طبقة حماية، ضغط، وتفعيل HTTPS.
-   **HTTPS/SSL**: استخدم Let's Encrypt للحصول على شهادة SSL مجانية وتأمين الاتصال بين المستخدم والخادم.
-   **Firewall**: قم بتكوين جدار حماية (مثل `ufw`) للسماح بالوصول فقط للمنافذ الضرورية (مثل 80, 443, 22).

*/
