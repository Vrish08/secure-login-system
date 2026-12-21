const Database = require("better-sqlite3");

const db = new Database("users.db");

db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
`);

// Add 2FA columns to existing database if they don't exist
const columns = db.prepare("PRAGMA table_info(users)").all();
const columnNames = columns.map(column => column.name);

if (!columnNames.includes("totp_secret")) {
    db.exec("ALTER TABLE users ADD COLUMN totp_secret TEXT");
}

if (!columnNames.includes("totp_enabled")) {
    db.exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0");
}

module.exports = db;