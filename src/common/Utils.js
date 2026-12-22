import crypto from 'crypto';
import util from 'util';

const scrypt = util.promisify(crypto.scrypt);
const ENCRYPTED_PREFIX = 'v2:';
const HASH_PREFIX = 'scrypt:';
const HASH_LENGTH = 64;

function envKey(name, bytes, hint = 'see Utils.generateKeys()') {
    const value = process.env[name];
    if (!value || !new RegExp(`^[0-9a-fA-F]{${bytes * 2}}$`).test(value)) {
        throw new Error(`${name} must be a ${bytes}-byte hex string (${hint})`);
    }
    return Buffer.from(value, 'hex');
}

function safeEqual(a, b) {
    const x = Buffer.from(a);
    const y = Buffer.from(b);
    return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export default class Utils {
    static arrayToLower(mcArray) {
        let tmp = mcArray.join('~').toLowerCase();
        return tmp.split('~');
    }

    static replaceAll(str, find, replace) {
        return str.replace(new RegExp(find.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&'), 'g'), replace);
    }

    /**
     * Cifra un texto con AES-256-GCM (IV aleatorio y autenticado) usando CRYPT_SECRET.
     * Devuelve `v2:` + base64(iv | authTag | cifrado). Cada llamada da un resultado distinto, así que
     * no sirve para comparar valores ni para guardar contraseñas: para eso, hashPassword.
     *
     * @param {*} text
     */
    static encrypt(text) {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', envKey('CRYPT_SECRET', 32), iv);
        const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
        return ENCRYPTED_PREFIX + Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
    }

    /**
     * Descifra un valor de encrypt. Lanza un error si el valor se ha manipulado o la clave no es la correcta.
     * Los valores sin el prefijo `v2:` son del formato anterior a la 0.4 (AES-256-CBC con IV fijo) y solo se
     * descifran mientras CRYPT_IV siga definido: migralos con upgradeSecret o migrateEncryptedColumn.
     *
     * @param {*} text
     */
    static decrypt(text) {
        if (!text.startsWith(ENCRYPTED_PREFIX)) {
            const iv = envKey('CRYPT_IV', 16, 'needed to decrypt values from lisco < 0.4 until they are migrated');
            const decipher = crypto.createDecipheriv('aes-256-cbc', envKey('CRYPT_SECRET', 32), iv);
            return Buffer.concat([decipher.update(Buffer.from(text, 'hex')), decipher.final()]).toString();
        }
        const data = Buffer.from(text.slice(ENCRYPTED_PREFIX.length), 'base64');
        const decipher = crypto.createDecipheriv('aes-256-gcm', envKey('CRYPT_SECRET', 32), data.subarray(0, 12), { authTagLength: 16 });
        decipher.setAuthTag(data.subarray(12, 28));
        return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8');
    }

    /**
     * Calcula el hash de una contraseña con scrypt y sal aleatoria: `scrypt:` + base64(sal) + `:` + base64(hash).
     *
     * @param {string} password
     */
    static async hashPassword(password) {
        const salt = crypto.randomBytes(16);
        const hash = await scrypt(String(password), salt, HASH_LENGTH);
        return `${HASH_PREFIX}${salt.toString('base64')}:${hash.toString('base64')}`;
    }

    /**
     * Comprueba una contraseña contra el valor guardado. Hasta que se migren, acepta también las contraseñas
     * cifradas con encrypt, incluidas las anteriores a la 0.4.
     *
     * @param {string} password
     * @param {string} stored
     */
    static async verifyPassword(password, stored) {
        if (typeof password !== 'string' || typeof stored !== 'string' || stored === '') {
            return false;
        }
        if (!stored.startsWith(HASH_PREFIX)) {
            return safeEqual(Utils.decrypt(stored), password);
        }
        const [salt = '', hash = ''] = stored.slice(HASH_PREFIX.length).split(':');
        const expected = Buffer.from(hash, 'base64');
        // Un hash vacío o truncado no puede dar por buena cualquier contraseña
        if (expected.length !== HASH_LENGTH) {
            return false;
        }
        return crypto.timingSafeEqual(expected, await scrypt(password, Buffer.from(salt, 'base64'), HASH_LENGTH));
    }

    /**
     * Pasa al formato actual un valor guardado con encrypt. Con `password: true` lo convierte en un hash
     * (hashPassword); si no, lo vuelve a cifrar. Lo que ya está en el formato actual se devuelve tal cual.
     * Necesita CRYPT_IV para los valores anteriores a la 0.4.
     *
     * @param {string} value
     * @param {{ password?: boolean }} options
     */
    static async upgradeSecret(value, { password = false } = {}) {
        if (!value) {
            return value;
        }
        if (password) {
            return value.startsWith(HASH_PREFIX) ? value : Utils.hashPassword(Utils.decrypt(value));
        }
        return value.startsWith(ENCRYPTED_PREFIX) ? value : Utils.encrypt(Utils.decrypt(value));
    }

    /**
     * Pasa al formato actual una columna entera con upgradeSecret. Pensado para una migración de Knex:
     *
     *   export const up = (knex) => Utils.migrateEncryptedColumn(knex, "users", "password", { password: true });
     *
     * Se puede repetir sin riesgo: solo actualiza las filas que no están en el formato actual.
     * Devuelve el número de filas actualizadas.
     *
     * @param {*} knex conexión o transacción de Knex
     * @param {string} table
     * @param {string} column
     * @param {{ key?: string, password?: boolean }} options `key`: columna única para localizar cada fila
     */
    static async migrateEncryptedColumn(knex, table, column, { key = 'id', password = false } = {}) {
        // shortcut: carga la tabla entera en memoria; paginar si se usa con tablas grandes
        const rows = await knex(table).select(key, column).whereNotNull(column);
        let updated = 0;
        for (const row of rows) {
            const value = await Utils.upgradeSecret(row[column], { password });
            if (value !== row[column]) {
                await knex(table).where(key, row[key]).update({ [column]: value });
                updated++;
            }
        }
        return updated;
    }


    /**
     * 
     * Utiliza una promise para ejecutar un setTimeout y hacer un falso sleep.
     * 
     * @param {*} ms 
     */
    static sleep(ms) {
        let promise_sleep = util.promisify(setTimeout);

        return promise_sleep(ms);
    }

    /**
     * Genera la clave CRYPT_SECRET para encrypt y decrypt
     */
    static generateKeys() {
        return {
            key: crypto.randomBytes(32).toString('hex')
        }
    }


    /**
     * "aplana" un objeto jerarquico en una estructura clave-valor.
     * 
     * @param {*} ob 
     * @returns 
     */
    static flattenObject(ob) {
        let toReturn = {};
        let flatObject;
        for (let i in ob) {
            if (!ob.hasOwnProperty(i)) {
                continue;
            }
            //Devolver los arrays tal cual
            if (ob[i] && Array === ob[i].constructor) {
                toReturn[i] = ob[i];
                continue;
            }
            if ((typeof ob[i]) === 'object') {
                flatObject = Utils.flattenObject(ob[i]);
                for (let x in flatObject) {
                    if (!flatObject.hasOwnProperty(x)) {
                        continue;
                    }
                    //Exclude arrays from the final result
                    if (flatObject[x] && Array === flatObject.constructor) {
                        continue;
                    }
                    toReturn[i + (!!isNaN(x) ? '.' + x : '')] = flatObject[x];
                }
            } else {
                toReturn[i] = ob[i];
            }
        }
        return toReturn;
    }

    /**
     * Invierte un objeto aplanado recuperando su forma original
     * 
     * @param {*} data 
     * @returns 
     */
    static unflatten(data) {
        var result = {}
        for (var i in data) {
            var keys = i.split('.')
            keys.reduce(function (r, e, j) {
                return r[e] || (r[e] = isNaN(Number(keys[j + 1])) ? (keys.length - 1 == j ? data[i] : {}) : [])
            }, result)
        }
        return result
    }

    /**
     * 
     * @returns 
     */
    static expressHandler() {

        return (fn) => {
            return function asyncUtilWrap(...args) {
                const fnReturn = fn(...args);
                const next = args[args.length - 1];
                return Promise.resolve(fnReturn).catch((e) => {
                    return next(e);
                });
            };
        };
    }
}

