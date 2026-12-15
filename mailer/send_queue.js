import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";
import nodemailer from "nodemailer";
import { MongoClient } from "mongodb";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..");
const pidFilePath = path.join(__dirname, "worker.pid");

dotenv.config({ path: path.join(projectRoot, ".env") });

const MONGO_URI = process.env.MONGO_URI;
if (!MONGO_URI) {
    console.error("[NodeMailer] MONGO_URI missing from .env");
    process.exit(1);
}

function loadSmtpAccounts() {
    const accounts = [];
    if (process.env.SMTP_ACCOUNTS_JSON) {
        try {
            const parsed = JSON.parse(process.env.SMTP_ACCOUNTS_JSON);
            if (Array.isArray(parsed)) {
                for (const acc of parsed) {
                    if (acc.user && acc.pass) {
                        accounts.push({
                            host: acc.host || process.env.SMTP_HOST || "smtp.gmail.com",
                            port: Number(acc.port || process.env.SMTP_PORT || 587),
                            user: acc.user,
                            pass: acc.pass,
                        });
                    }
                }
            }
        } catch (err) {
            console.warn("[NodeMailer] Invalid SMTP_ACCOUNTS_JSON:", err.message);
        }
    }

    if (process.env.MAIL_USERNAME && process.env.MAIL_PASSWORD) {
        accounts.push({
            host: process.env.SMTP_HOST || "smtp.gmail.com",
            port: Number(process.env.SMTP_PORT || 587),
            user: process.env.MAIL_USERNAME,
            pass: process.env.MAIL_PASSWORD,
        });
    }

    for (let i = 2; i <= 10; i++) {
        const u = process.env[`MAIL_USERNAME_${i}`];
        const p = process.env[`MAIL_PASSWORD_${i}`];
        if (u && p) {
            accounts.push({
                host: process.env[`SMTP_HOST_${i}`] || process.env.SMTP_HOST || "smtp.gmail.com",
                port: Number(process.env[`SMTP_PORT_${i}`] || process.env.SMTP_PORT || 587),
                user: u,
                pass: p,
            });
        }
    }
    return accounts;
}

function isQuotaOrRateLimitError(err) {
    const msg = `${err?.message || ""} ${err?.response || ""}`.toLowerCase();
    return (
        msg.includes("daily user sending limit") ||
        msg.includes("5.4.5") ||
        msg.includes("quota") ||
        msg.includes("too many") ||
        msg.includes("421") ||
        msg.includes("rate limit")
    );
}

function createTransporter(acc) {
    return nodemailer.createTransport({
        host: acc.host,
        port: acc.port,
        secure: acc.port === 465,
        pool: true,
        maxConnections: 3,
        maxMessages: Infinity,
        rateDelta: 1000,
        rateLimit: 5,
        auth: {
            user: acc.user,
            pass: acc.pass,
        },
    });
}

async function processQueue(db) {
    const queue = db.collection("email_queue");
    await queue.createIndex({ job_id: 1, recipient_email: 1 }, { unique: true });
    await queue.createIndex({ status: 1, created_at: 1 });

    // Recover any stale "sending" items from an interrupted process
    await queue.updateMany(
        { status: "sending" },
        { $set: { status: "pending" } }
    );

    const accounts = loadSmtpAccounts();
    if (accounts.length === 0) {
        console.warn("[NodeMailer] No SMTP accounts configured in .env; skipping.");
        return { sent: 0, paused: 0, failed: 0 };
    }

    let accountIdx = 0;
    let transporter = createTransporter(accounts[accountIdx]);
    let sentCount = 0;
    let pausedCount = 0;
    let failedCount = 0;

    while (true) {
        const doc = await queue.findOneAndUpdate(
            { status: { $in: ["pending", "paused_quota"] } },
            { $set: { status: "sending", last_attempt_at: Date.now() / 1000 }, $inc: { attempts: 1 } },
            { sort: { created_at: 1, _id: 1 }, returnDocument: "after" }
        );

        if (!doc) {
            break;
        }

        try {
            await transporter.sendMail({
                from: accounts[accountIdx].user,
                to: doc.recipient_email,
                subject: doc.subject,
                text: doc.text || "",
                html: doc.html || undefined,
            });

            await queue.updateOne(
                { _id: doc._id },
                {
                    $set: {
                        status: "sent",
                        sent_at: Date.now() / 1000,
                        sent_via: accounts[accountIdx].user,
                        last_error: "",
                    },
                }
            );
            sentCount++;
        } catch (err) {
            if (isQuotaOrRateLimitError(err)) {
                // Revert to paused_quota so it will resume without repeating sent mails
                await queue.updateOne(
                    { _id: doc._id },
                    { $set: { status: "paused_quota", last_error: err.message } }
                );
                transporter.close();

                if (accountIdx + 1 < accounts.length) {
                    accountIdx++;
                    console.warn(`[NodeMailer] Quota hit on previous account; switching to ${accounts[accountIdx].user}`);
                    transporter = createTransporter(accounts[accountIdx]);
                    continue;
                } else {
                    pausedCount++;
                    console.warn(`[NodeMailer] SMTP quota reached. Remaining emails stay paused and will resume from ${doc.recipient_email} on next run.`);
                    break;
                }
            } else {
                await queue.updateOne(
                    { _id: doc._id },
                    {
                        $set: {
                            status: (doc.attempts || 1) >= 3 ? "failed" : "pending",
                            last_error: err.message,
                        },
                    }
                );
                failedCount++;
            }
        }
    }

    transporter.close();
    console.log(`[NodeMailer] Done. Sent: ${sentCount}, Paused (Quota): ${pausedCount}, Failed/Retry: ${failedCount}`);
    return { sent: sentCount, paused: pausedCount, failed: failedCount };
}

async function main() {
    const watchMode = process.argv.includes("--watch");
    if (watchMode) {
        try {
            if (fs.existsSync(pidFilePath)) {
                const oldPid = Number(fs.readFileSync(pidFilePath, "utf-8").trim());
                if (oldPid && oldPid !== process.pid) {
                    try {
                        process.kill(oldPid, 0);
                        // Another watch worker is already running
                        process.exit(0);
                    } catch {
                        // Stale PID file
                    }
                }
            }
            fs.writeFileSync(pidFilePath, String(process.pid), "utf-8");
        } catch (e) {
            console.warn("[NodeMailer] PID lock warning:", e.message);
        }
    }

    const client = new MongoClient(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
    await client.connect();
    const db = client.db("college_events");

    if (!watchMode) {
        await processQueue(db);
        await client.close();
        return;
    }

    const quotaRetryMs = Number(process.env.QUOTA_RETRY_MS || 15 * 60 * 1000);
    const idlePollMs = 10000;
    console.log("[NodeMailer] Auto-resume watch daemon started.");
    while (true) {
        let waitMs = idlePollMs;
        try {
            const stats = await processQueue(db);
            if (stats.paused > 0) {
                waitMs = quotaRetryMs;
            }
        } catch (err) {
            console.error("[NodeMailer] Worker error:", err.message);
        }
        await new Promise((r) => setTimeout(r, waitMs));
    }
}

main().catch((err) => {
    console.error("[NodeMailer] Fatal error:", err);
    process.exit(1);
});
