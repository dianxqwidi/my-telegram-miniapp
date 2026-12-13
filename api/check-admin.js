
const crypto = require("crypto");

module.exports = (req, res) => {
    if (req.method !== "POST") {
        return res.status(405).json({
            ok: false,
            message: "Method not allowed"
        });
    }

    try {
        const { initData } = req.body || {};

        if (!initData || typeof initData !== "string") {
            return res.status(401).json({
                ok: false,
                message: "Telegram authorization required"
            });
        }

        const params = new URLSearchParams(initData);
        const receivedHash = params.get("hash");

        if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
            return res.status(401).json({
                ok: false,
                message: "Invalid authorization"
            });
        }

        params.delete("hash");

        const dataCheckString = [...params.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([key, value]) => `${key}=${value}`)
            .join("\n");

        const secretKey = crypto
            .createHmac("sha256", "WebAppData")
            .update(process.env.BOT_TOKEN)
            .digest();

        const calculatedHash = crypto
            .createHmac("sha256", secretKey)
            .update(dataCheckString)
            .digest("hex");

        const valid = crypto.timingSafeEqual(
            Buffer.from(calculatedHash, "hex"),
            Buffer.from(receivedHash, "hex")
        );

        if (!valid) {
            return res.status(401).json({
                ok: false,
                message: "Invalid Telegram signature"
            });
        }

        const authDate = Number(params.get("auth_date"));

        if (
            !Number.isFinite(authDate) ||
            authDate > Math.floor(Date.now() / 1000) + 30 ||
            Math.floor(Date.now() / 1000) - authDate > 86400
        ) {
            return res.status(401).json({
                ok: false,
                message: "Authorization expired"
            });
        }

        const user = JSON.parse(params.get("user") || "{}");

        const adminIds = (process.env.ADMIN_IDS || "")
            .split(",")
            .map(id => id.trim())
            .filter(Boolean);

        if (!adminIds.includes(String(user.id))) {
            return res.status(403).json({
                ok: false,
                message: "Access denied"
            });
        }

        return res.status(200).json({
            ok: true,
            message: "Admin access granted"
        });

    } catch (error) {
        return res.status(400).json({
            ok: false,
            message: "Authorization error"
        });
    }
};
