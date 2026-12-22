import { expect } from "chai";
import knex from "knex";

import { Utils } from "../../src/index.js";

// Valores generados con lisco < 0.4 (AES-256-CBC con el CRYPT_IV de test/mocha.env.js)
const LEGACY_ASDFASDF = "51c4a40ef83b83d21c3ed98e6e661448";
const LEGACY_ADMIN = "ee7646601f245dc9d098678949753e2e";

describe("Utils", () => {
    it("#arrayToLower()", async () => {
        const result = Utils.arrayToLower(["BANANA"]);

        expect(result).to.contain("banana");
    });

    it("#replaceAll()", async () => {
        const result = Utils.replaceAll("foo|boo|poo", "oo", "aaa");

        expect(result).to.eq("faaa|baaa|paaa");
    });

    it("#encrypt() y #decrypt() con IV aleatorio", async () => {
        const first = Utils.encrypt("asdfasdf");
        const second = Utils.encrypt("asdfasdf");

        expect(first).to.match(/^v2:/);
        expect(first).not.to.eq(second);
        expect(Utils.decrypt(first)).to.eq("asdfasdf");
        expect(Utils.decrypt(second)).to.eq("asdfasdf");
    });

    it("#decrypt() rechaza un valor manipulado", async () => {
        const data = Buffer.from(Utils.encrypt("asdfasdf").slice(3), "base64");
        data[data.length - 1] ^= 1;

        expect(() => Utils.decrypt("v2:" + data.toString("base64"))).to.throw();
    });

    it("#decrypt() rechaza una clave distinta", async () => {
        const encrypted = Utils.encrypt("asdfasdf");
        const secret = process.env.CRYPT_SECRET;
        process.env.CRYPT_SECRET = Utils.generateKeys().key;
        try {
            expect(() => Utils.decrypt(encrypted)).to.throw();
        } finally {
            process.env.CRYPT_SECRET = secret;
        }
    });

    it("#encrypt() exige un CRYPT_SECRET válido", async () => {
        const secret = process.env.CRYPT_SECRET;
        process.env.CRYPT_SECRET = "abc";
        try {
            expect(() => Utils.encrypt("asdfasdf")).to.throw(/CRYPT_SECRET/);
        } finally {
            process.env.CRYPT_SECRET = secret;
        }
    });

    it("#decrypt() de valores anteriores a la 0.4", async () => {
        expect(Utils.decrypt(LEGACY_ASDFASDF)).to.eq("asdfasdf");
    });

    it("#decrypt() de valores anteriores a la 0.4 sin CRYPT_IV", async () => {
        const iv = process.env.CRYPT_IV;
        delete process.env.CRYPT_IV;
        try {
            expect(() => Utils.decrypt(LEGACY_ASDFASDF)).to.throw(/CRYPT_IV/);
        } finally {
            process.env.CRYPT_IV = iv;
        }
    });

    it("#hashPassword() y #verifyPassword()", async () => {
        const hash = await Utils.hashPassword("admin");

        expect(hash).to.match(/^scrypt:/);
        expect(hash).not.to.eq(await Utils.hashPassword("admin"));
        expect(await Utils.verifyPassword("admin", hash)).to.be.true;
        expect(await Utils.verifyPassword("otra", hash)).to.be.false;
    });

    it("#verifyPassword() acepta contraseñas cifradas hasta migrarlas", async () => {
        expect(await Utils.verifyPassword("admin", LEGACY_ADMIN)).to.be.true;
        expect(await Utils.verifyPassword("otra", LEGACY_ADMIN)).to.be.false;
        expect(await Utils.verifyPassword("admin", Utils.encrypt("admin"))).to.be.true;
        expect(await Utils.verifyPassword("otra", Utils.encrypt("admin"))).to.be.false;
    });

    it("#verifyPassword() no acepta hashes vacíos, truncados ni datos que faltan", async () => {
        const hash = await Utils.hashPassword("admin");

        expect(await Utils.verifyPassword("admin", "scrypt:")).to.be.false;
        expect(await Utils.verifyPassword("admin", "scrypt::")).to.be.false;
        expect(await Utils.verifyPassword("admin", hash.slice(0, -8))).to.be.false;
        expect(await Utils.verifyPassword("admin", "")).to.be.false;
        expect(await Utils.verifyPassword("admin", null)).to.be.false;
        expect(await Utils.verifyPassword(undefined, hash)).to.be.false;
    });

    it("#upgradeSecret()", async () => {
        const reencrypted = await Utils.upgradeSecret(LEGACY_ASDFASDF);
        expect(reencrypted).to.match(/^v2:/);
        expect(Utils.decrypt(reencrypted)).to.eq("asdfasdf");
        expect(await Utils.upgradeSecret(reencrypted)).to.eq(reencrypted);

        const hashed = await Utils.upgradeSecret(LEGACY_ADMIN, { password: true });
        expect(hashed).to.match(/^scrypt:/);
        expect(await Utils.verifyPassword("admin", hashed)).to.be.true;
        expect(await Utils.upgradeSecret(hashed, { password: true })).to.eq(hashed);

        expect(await Utils.upgradeSecret(null)).to.be.null;
    });

    it("#migrateEncryptedColumn()", async () => {
        const db = knex({ client: "sqlite3", connection: { filename: ":memory:" }, useNullAsDefault: true });
        try {
            await db.schema.createTable("users", (table) => {
                table.increments("id");
                table.string("password");
                table.string("token");
            });
            await db("users").insert([
                { password: LEGACY_ADMIN, token: LEGACY_ASDFASDF },
                { password: await Utils.hashPassword("ya migrada"), token: Utils.encrypt("asdfasdf") },
                { password: null, token: null },
            ]);

            expect(await Utils.migrateEncryptedColumn(db, "users", "password", { password: true })).to.eq(1);
            expect(await Utils.migrateEncryptedColumn(db, "users", "token")).to.eq(1);
            expect(await Utils.migrateEncryptedColumn(db, "users", "password", { password: true })).to.eq(0);

            const [first, second, third] = await db("users").orderBy("id");
            expect(await Utils.verifyPassword("admin", first.password)).to.be.true;
            expect(first.password).to.match(/^scrypt:/);
            expect(Utils.decrypt(first.token)).to.eq("asdfasdf");
            expect(await Utils.verifyPassword("ya migrada", second.password)).to.be.true;
            expect(third.password).to.be.null;
        } finally {
            await db.destroy();
        }
    });

    it("#generateKeys()", async () => {
        const result = Utils.generateKeys();

        expect(result).to.have.property("key").that.match(/^[0-9a-f]{64}$/);
        expect(result).not.to.have.property("iv");
    });
});
