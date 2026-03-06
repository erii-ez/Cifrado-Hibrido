const express = require("express");
const crypto = require("crypto");
const path = require("path");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json({ limit: "10mb" }));
app.use(express.static(path.join(__dirname, "public")));

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

app.get("/api/public-key", (_req, res) => {
  res.json({ publicKey });
});

app.post("/api/secure-message", (req, res) => {
  try {
    const { encryptedMessage, encryptedKey, iv } = req.body;

    if (!encryptedMessage || !encryptedKey || !iv) {
      return res.status(400).json({ error: "Faltan campos en el payload." });
    }

    console.log("Mensaje cifrado (AES-256-CBC): " + encryptedMessage);
    console.log("Clave AES cifrada (RSA-OAEP): " + encryptedKey);
    console.log("IV (Base64): " + iv);

    const aesKeyBuffer = crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      Buffer.from(encryptedKey, "base64")
    );

    const ivBuffer = Buffer.from(iv, "base64");
    const decipher = crypto.createDecipheriv("aes-256-cbc", aesKeyBuffer, ivBuffer);
    let decrypted = decipher.update(Buffer.from(encryptedMessage, "base64"));
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    const originalMessage = decrypted.toString("utf-8");

    console.log(`Mensaje original "${originalMessage}"`);

    res.json({ success: true, message: "Mensaje descifrado correctamente.", original: originalMessage });
  } catch (err) {
    console.error("Error al descifrar:", err.message);
    res.status(500).json({ error: "No se pudo descifrar el mensaje." });
  }
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Servidor escuchando en http://localhost:${PORT}`);
});