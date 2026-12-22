var helmet = require('helmet');
var express = require('express');
var compression = require('compression');
var cors = require('cors');
var fileUpload = require('express-fileupload');
var url = require('url');
var lodash = require('lodash');
var fs = require('fs');
var util = require('util');
var crypto = require('crypto');
var chokidar = require('chokidar');
var jsonwebtoken = require('jsonwebtoken');
var uuid = require('uuid');
var http = require('http');
var https = require('https');
var path = require('path');
var cluster = require('cluster');
var socket_io = require('socket.io');
var sticky = require('@socket.io/sticky');
var clusterAdapter = require('@socket.io/cluster-adapter');
var os = require('os');
var events = require('events');
var ClusterMessages = require('cluster-messages');
var log4js = require('log4js');
var promises = require('node:fs/promises');
var pathToRegexp = require('path-to-regexp');
var moment = require('moment');
var fqlParser = require('@landra_sistemas/fql-parser');
var Knex = require('knex');
var net = require('net');
var repl = require('repl');
var yargs = require('yargs/yargs');
var helpers = require('yargs/helpers');

function _interopDefaultLegacy (e) { return e && typeof e === 'object' && 'default' in e ? e : { 'default': e }; }

function _interopNamespace(e) {
    if (e && e.__esModule) return e;
    var n = Object.create(null);
    if (e) {
        Object.keys(e).forEach(function (k) {
            if (k !== 'default') {
                var d = Object.getOwnPropertyDescriptor(e, k);
                Object.defineProperty(n, k, d.get ? d : {
                    enumerable: true,
                    get: function () { return e[k]; }
                });
            }
        });
    }
    n["default"] = e;
    return n;
}

var helmet__default = /*#__PURE__*/_interopDefaultLegacy(helmet);
var express__default = /*#__PURE__*/_interopDefaultLegacy(express);
var compression__default = /*#__PURE__*/_interopDefaultLegacy(compression);
var cors__default = /*#__PURE__*/_interopDefaultLegacy(cors);
var fileUpload__default = /*#__PURE__*/_interopDefaultLegacy(fileUpload);
var url__default = /*#__PURE__*/_interopDefaultLegacy(url);
var lodash__default = /*#__PURE__*/_interopDefaultLegacy(lodash);
var fs__default = /*#__PURE__*/_interopDefaultLegacy(fs);
var util__default = /*#__PURE__*/_interopDefaultLegacy(util);
var crypto__default = /*#__PURE__*/_interopDefaultLegacy(crypto);
var chokidar__default = /*#__PURE__*/_interopDefaultLegacy(chokidar);
var jsonwebtoken__default = /*#__PURE__*/_interopDefaultLegacy(jsonwebtoken);
var uuid__namespace = /*#__PURE__*/_interopNamespace(uuid);
var http__default = /*#__PURE__*/_interopDefaultLegacy(http);
var https__default = /*#__PURE__*/_interopDefaultLegacy(https);
var path__default = /*#__PURE__*/_interopDefaultLegacy(path);
var cluster__default = /*#__PURE__*/_interopDefaultLegacy(cluster);
var os__default = /*#__PURE__*/_interopDefaultLegacy(os);
var ClusterMessages__default = /*#__PURE__*/_interopDefaultLegacy(ClusterMessages);
var log4js__default = /*#__PURE__*/_interopDefaultLegacy(log4js);
var moment__default = /*#__PURE__*/_interopDefaultLegacy(moment);
var Knex__default = /*#__PURE__*/_interopDefaultLegacy(Knex);
var net__default = /*#__PURE__*/_interopDefaultLegacy(net);
var repl__default = /*#__PURE__*/_interopDefaultLegacy(repl);
var yargs__default = /*#__PURE__*/_interopDefaultLegacy(yargs);

const scrypt = util__default["default"].promisify(crypto__default["default"].scrypt);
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
  return x.length === y.length && crypto__default["default"].timingSafeEqual(x, y);
}
class Utils {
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
    const iv = crypto__default["default"].randomBytes(12);
    const cipher = crypto__default["default"].createCipheriv('aes-256-gcm', envKey('CRYPT_SECRET', 32), iv);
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
      const decipher = crypto__default["default"].createDecipheriv('aes-256-cbc', envKey('CRYPT_SECRET', 32), iv);
      return Buffer.concat([decipher.update(Buffer.from(text, 'hex')), decipher.final()]).toString();
    }
    const data = Buffer.from(text.slice(ENCRYPTED_PREFIX.length), 'base64');
    const decipher = crypto__default["default"].createDecipheriv('aes-256-gcm', envKey('CRYPT_SECRET', 32), data.subarray(0, 12), {
      authTagLength: 16
    });
    decipher.setAuthTag(data.subarray(12, 28));
    return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8');
  }

  /**
   * Calcula el hash de una contraseña con scrypt y sal aleatoria: `scrypt:` + base64(sal) + `:` + base64(hash).
   *
   * @param {string} password
   */
  static async hashPassword(password) {
    const salt = crypto__default["default"].randomBytes(16);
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
    return crypto__default["default"].timingSafeEqual(expected, await scrypt(password, Buffer.from(salt, 'base64'), HASH_LENGTH));
  }

  /**
   * Pasa al formato actual un valor guardado con encrypt. Con `password: true` lo convierte en un hash
   * (hashPassword); si no, lo vuelve a cifrar. Lo que ya está en el formato actual se devuelve tal cual.
   * Necesita CRYPT_IV para los valores anteriores a la 0.4.
   *
   * @param {string} value
   * @param {{ password?: boolean }} options
   */
  static async upgradeSecret(value, {
    password = false
  } = {}) {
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
  static async migrateEncryptedColumn(knex, table, column, {
    key = 'id',
    password = false
  } = {}) {
    // shortcut: carga la tabla entera en memoria; paginar si se usa con tablas grandes
    const rows = await knex(table).select(key, column).whereNotNull(column);
    let updated = 0;
    for (const row of rows) {
      const value = await Utils.upgradeSecret(row[column], {
        password
      });
      if (value !== row[column]) {
        await knex(table).where(key, row[key]).update({
          [column]: value
        });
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
    let promise_sleep = util__default["default"].promisify(setTimeout);
    return promise_sleep(ms);
  }

  /**
   * Genera la clave CRYPT_SECRET para encrypt y decrypt
   */
  static generateKeys() {
    return {
      key: crypto__default["default"].randomBytes(32).toString('hex')
    };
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
      if (typeof ob[i] === 'object') {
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
    var result = {};
    for (var i in data) {
      var keys = i.split('.');
      keys.reduce(function (r, e, j) {
        return r[e] || (r[e] = isNaN(Number(keys[j + 1])) ? keys.length - 1 == j ? data[i] : {} : []);
      }, result);
    }
    return result;
  }

  /**
   * 
   * @returns 
   */
  static expressHandler() {
    return fn => {
      return function asyncUtilWrap(...args) {
        const fnReturn = fn(...args);
        const next = args[args.length - 1];
        return Promise.resolve(fnReturn).catch(e => {
          return next(e);
        });
      };
    };
  }
}

class I18nLoader {
  constructor(disableWatchers) {
    this.watcher = {};
    this.disableWatchers = disableWatchers;
  }

  /**
   *
   * @param lang
   * @param callback
   */
  async load(custom) {
    const lang = custom || process.env.DEFAULT_LANG;
    if (!this.currentData) {
      this.currentData = {};
    }
    if (!this.currentDataFlat) {
      this.currentDataFlat = {};
    }
    const file = process.cwd() + "/i18n/lang_" + lang + ".json";
    if (!this.disableWatchers) {
      // Initialize watcher.
      this.watcher[lang] = chokidar__default["default"].watch(file, {
        ignored: /(^|[/\\])\../,
        // ignore dotfiles
        persistent: true
      });
      //Add change watcher
      this.watcher[lang].on("change", path => this.loadFile(path, lang));
    }

    //Initialize file load
    await this.loadFile(file, lang);
  }

  /**
   * Carga el archivo de traducciones.
   *
   * @param {*} file
   * @param {*} lang
   */
  async loadFile(file, lang) {
    const readfile = util__default["default"].promisify(fs__default["default"].readFile);
    try {
      const data = await readfile(file, "utf8");
      var parsedData = JSON.parse(data);
      this.currentDataFlat[lang] = Utils.flattenObject(parsedData);
      this.currentData[lang] = parsedData;
    } catch (ex) {
      if ((ex == null ? void 0 : ex.code) === "ENOENT") {
        return console.log("Lang file does not exist. Create it on ./i18n/lang_{xx}.json");
      }
      console.error(ex);
    }
  }

  /**
   *
   * @param {*} key
   */
  async translate(key, lang) {
    if (!lang) lang = process.env.DEFAULT_LANG;
    if (this.currentDataFlat && this.currentDataFlat[lang] && this.currentDataFlat[lang][key]) {
      return this.currentData[lang][key];
    }
    if (!this.currentDataFlat || !this.currentDataFlat[lang]) {
      await this.load(lang);
      if (this.currentDataFlat && this.currentDataFlat[lang] && this.currentDataFlat[key]) {
        return this.currentDataFlat[lang][key];
      }
    }
    return "undefined." + key;
  }
}

class JsonResponse {
  constructor(success, data, message, total) {
    this.data = data;
    this.success = success;
    this.total = total;
    this.message = message || '';
  }
  toJson() {
    return this;
  }
}

/**
 * Example to refresh tokens using https://github.com/auth0/node-jsonwebtoken
 * It was requested to be introduced at as part of the jsonwebtoken library,
 * since we feel it does not add too much value but it will add code to mantain
 * we won't include it.
 *
 * I create this gist just to help those who want to auto-refresh JWTs.
 */
class TokenGenerator {
  constructor(privateKey, options) {
    this.privateKey = privateKey;
    this.options = options;
  }
  sign(payload) {
    const jwtSignOptions = {
      ...this.options,
      jwtid: uuid__namespace.v4()
    };
    return jsonwebtoken__default["default"].sign(payload, this.privateKey, jwtSignOptions);
  }
  verify(token) {
    return jsonwebtoken__default["default"].verify(token, this.privateKey, this.options);
  }
  refresh(token) {
    const payload = jsonwebtoken__default["default"].verify(token, this.privateKey, this.options);
    delete payload.sub;
    delete payload.iss;
    delete payload.aud;
    delete payload.iat;
    delete payload.exp;
    delete payload.nbf;
    delete payload.jti; //We are generating a new token, if you are using jwtid during signing, pass it in refreshOptions
    const jwtSignOptions = {
      ...this.options,
      jwtid: uuid__namespace.v4()
    };
    // The first signing converted all needed options into claims, they are already in the payload
    return jsonwebtoken__default["default"].sign(payload, this.privateKey, jwtSignOptions);
  }
}

/**
 * Clase servidor encargada de configurar las rutas.
 *
 * que el codigo se disperse entre diferentes proyectos.
 */
class Server {
  /**
   *
   * @param {*} config
   * @param {*} statics
   * @param {*} routes
   */
  constructor(config, statics, routes, ioevents) {
    this.app = express__default["default"]();
    this.express_config = lodash__default["default"].defaultsDeep(config, {
      helmet: true,
      json: true,
      urlencoded: true,
      compression: true,
      cors: {
        origin: true,
        credentials: true
      },
      fileupload: true,
      socketio: {
        transports: ["websocket"]
      },
      traceRequests: false,
      prefix: undefined
    });
    this.statics = statics;
    this.routes = routes;
    this.ioevents = ioevents;
  }

  /**
   * Inicializa el servidor
   */
  async initialize() {
    this.config(this.express_config);
    if (this.customizeExpress) {
      await this.customizeExpress(this.app);
    }
    await this.configureRoutes(this.routes);
    await this.errorHandler();
    await this.configureIoEvents(this.ioevents);
  }

  /**
   * Funcion sobreescribible para personalizar los componentes cargados en Express
   *
   * Aqui se pueden poner cosas como:
   *
   * this.app.use(cookieParser())... etc
   */
  customizeExpress() {}

  /**
   * Se encarga de realizar la configuración inicial del servidor
   *
   */
  config(config) {
    if (config && config.helmet) {
      //Security
      this.app.use(helmet__default["default"](config && lodash__default["default"].isObject(config.helmet) ? config.helmet : undefined));
    }
    if (config && config.json) {
      //mount json form parser
      this.app.use(express__default["default"].json());
    }
    if (config && config.urlencoded) {
      //mount query string parser
      this.app.use(express__default["default"].urlencoded({
        extended: true
      }));
    }
    if (config && config.compression) {
      // compress responses
      this.app.use(compression__default["default"]());
    }
    if (config && config.cors) {
      //Enable cors to allow external references
      this.app.options(/.*/, cors__default["default"](config && lodash__default["default"].isObject(config.cors) && config.cors));
      this.app.use(cors__default["default"](config && lodash__default["default"].isObject(config.cors) && config.cors));
    }
    if (config && config.fileupload) {
      // upload middleware
      this.app.use(fileUpload__default["default"]());
    }
    if (this.statics) {
      //add static paths
      for (const idx in this.statics) {
        this.app.use(idx, express__default["default"].static(this.statics[idx]));
      }
    }

    //Logging
    if (config && config.traceRequests === true && process.env.DISABLE_LOGGER != "true") {
      this.app.use((request, response, next) => {
        request.requestTime = Date.now();
        response.on("finish", () => {
          let pathname = url__default["default"].parse(request.url).pathname;
          let end = Date.now() - request.requestTime;
          let user = request && request.session && request.session.user_id || "";
          console.debug("APIRequest[" + process.pid + "]::. [" + request.method + "] (user:" + user + ")  " + pathname + " |-> took: " + end + " ms");
          console.debug(JSON.stringify(request.body));
        });
        next();
      });
    }
  }

  /**
   * Crea el cargador automatico de rutas
   */
  configureRoutes(routes) {
    const router = express__default["default"].Router();
    this.app.use(router);

    //create controllers
    this.loadRoutes(this.app, routes);
  }

  /**
   * Instancia la lista de rutas disponibles
   * @param apps
   * @returns {*}
   */
  loadRoutes(app, routes) {
    if (!routes) return;
    for (const route of routes) {
      var _this$express_config;
      if (!route) {
        console.warn("Empty route");
        continue;
      }
      let router = route.configure();

      //perform autoconfig for base api crud operations
      if (route.entity) {
        router = route.configure(route.entity, {
          service: route.service,
          table: route.table
        });
      }

      //load shorthand routes
      if (!lodash__default["default"].isEmpty(route.routes)) {
        const exAsync = Utils.expressHandler();
        for (const path in route.routes) {
          const cfg = route.routes[path];
          const normalizedPath = this.normalizeRoutePath(path);
          for (const method in cfg) {
            const handler = cfg[method];
            if (Array.isArray(handler)) {
              //Securización (keycloak)
              router[method](normalizedPath, handler[0], exAsync(handler[1]));
            } else {
              router[method](normalizedPath, exAsync(handler));
            }
          }
        }
      }
      if (router && (_this$express_config = this.express_config) != null && _this$express_config.prefix) {
        var _this$express_config2;
        app.use((_this$express_config2 = this.express_config) == null ? void 0 : _this$express_config2.prefix, router);
      } else if (router) {
        app.use(router);
      }
    }
  }

  /**
   * Compatibilidad de rutas legacy para Express 5/path-to-regexp.
   */
  normalizeRoutePath(path) {
    if (path === "*" || path === "/*") {
      return /.*/;
    }
    return path;
  }

  /**
   * Configura los eventos por defecto escuchados por el servidor de socketio desde el proceso main. 
   * Sirve principalmente en modo cluster para determinar que eventos serán escuchados por todos los sockets.
   * 
   * 
   * @param {*} ioevents 
   * @returns 
   */
  configureIoEvents(ioevents) {
    const io = this.io;
    if (!io || !ioevents) return;
    for (const eventName in ioevents) {
      const handler = ioevents[eventName];
      this.io.on(eventName, handler);
    }
  }

  /**
   * Errores
   */
  errorHandler() {
    // error handler
    this.app.use((err, req, res, next) => {
      let jsRes = new JsonResponse();
      jsRes.success = false;
      jsRes.message = err.message; //!FIXME protect error displaying in REST Responses
      console.error(err);
      res.status(500).json(jsRes.toJson());
    });
  }
}

/**
 * Inicializa la escucha del server en modo cluster
 */
class ClusterServer extends events.EventEmitter {
  constructor(app) {
    super();
    if (!process.env.PORT) {
      console.log("Using 3000 as default port. Customize via env PORT.");
    }
    this.port = this.normalizePort(process.env.PORT || 3000);
    this.clustered = process.env.CLUSTERED;
    this.workers = [];
    this.app = app;
    this.executeOnlyMain = () => {};
  }
  setServerCls(cls) {
    this.server = cls;
  }

  /**
   * Iniciar el servidor en el puerto y con la configuración seleccionadas.
   */
  async start() {
    if (this.clustered == "true") {
      this.initClustered();
    } else {
      this.executeOnlyMain();
      await this.initUnclustered();
    }
  }

  /**
   * Inicializa el servidor de socketio en el puerto siguiente al configurado.
   *
   * Se puede desactivar mediante la config socketio: false al realizar el App.init()
   */
  configureSocketIO(server) {
    var _this$server$express_;
    if (!((_this$server$express_ = this.server.express_config) != null && _this$server$express_.socketio)) {
      return;
    }
    if (this.clustered !== "true") {
      this.server.io = new socket_io.Server(this.server.express_config && this.server.express_config.socketio);
      this.server.io.listen(server);
      this.app.io = this.server.io;
      return;
    }
    if (this.clustered === "true") {
      if (cluster__default["default"].isPrimary) {
        // setup sticky sessions
        sticky.setupMaster(server, {
          loadBalancingMethod: "least-connection"
        });
        // setup connections between the workers
        clusterAdapter.setupPrimary();
        cluster__default["default"].setupPrimary({
          serialization: "advanced"
        });
      } else {
        this.server.io = new socket_io.Server(this.server.express_config && this.server.express_config.socketio);
        this.server.io.listen(server);
        this.server.io.adapter(clusterAdapter.createAdapter());
        sticky.setupWorker(this.server.io);
        this.app.io = this.server.io;
      }
      return;
    }
  }

  /**
   * Inicializa la clase server encargada del control de las solicitudes en forma multiproceso.
   *
   */
  async initClustered() {
    //Launch cluster
    if (cluster__default["default"].isPrimary) {
      this.executeOnlyMain();
      let messages = new ClusterMessages__default["default"]();
      messages.on("event", (msg, callback) => {
        if (msg && msg.event) {
          if (process.env.DEBUG_EVENTS == true) {
            console.debug(`Received '${msg.event}' from ${msg.props.owner} at Master`);
          }
          //Desencadenar en el proceso principal tambien
          this.app.events.emit(msg.event, msg.props, callback);
        }
      });

      //Count the machine's CPUs
      const cpuCount = os__default["default"].cpus().length;

      //Create a worker for each CPU
      for (let idx = 0; idx < cpuCount; idx += 1) {
        this.initWorker();
      }

      //Listen for dying workers
      cluster__default["default"].on("exit", worker => {
        //Replace the dead worker, we're not sentimental
        console.log("Worker " + worker.id + " died :(");
        this.initWorker();
      });
    } else {
      await this.initUnclustered();
      console.log(`Worker ${process.pid} started`);
    }
  }
  /**
   * Inicia un worker
   */
  initWorker() {
    let worker = cluster__default["default"].fork();
    console.log(`Running worker ${worker.process.pid}`);
    this.workers.push(worker);
  }

  /**
   * Inicializa la clase server encargada del control de las solicitudes en un unico proceso.
   *
   */
  async initUnclustered() {
    this.server.port = this.port;
    //create http server
    let server = http__default["default"].Server(this.server.app);

    //Configure socketio if applies
    this.configureSocketIO(server);
    await this.server.initialize();
    if (this.server.beforeListen) await this.server.beforeListen();
    //listen on provided ports
    server.listen(this.server.port);
    if (this.server.afterListen) await this.server.afterListen();

    //add error handler
    server.on("error", err => {
      this.handleErrors(err, this.server.port);
    });
    //start listening on port
    server.on("listening", () => {
      console.log("Server Worker running on port: " + this.port + "!");
      this.emit("listening", this.port);
    });
    if (process.env.SSL && process.env.SSL == "true") {
      if (!process.env.SSL_KEY || !process.env.SSL_CERT || !process.env.SSL_PASS) {
        console.error("Invalid SSL configuration. SLL_KEY, SSL_CERT and SSL_PASS needed");
        process.exit(0);
      }
      var key = fs__default["default"].readFileSync(path__default["default"].resolve(process.cwd(), process.env.SSL_KEY || "key.pem"));
      var cert = fs__default["default"].readFileSync(path__default["default"].resolve(process.cwd(), process.env.SSL_CERT || "cert.pem"));
      var options = {
        key: key,
        cert: cert,
        passphrase: process.env.SSL_PASS
      };
      if (!process.env.SSL_PORT) {
        console.log("Using 3443 as ssl default port. Customize via env SSL_PORT.");
      }
      var sslPort = this.normalizePort(process.env.SSL_PORT || 3443);
      var serverSsl = https__default["default"].createServer(options, this.server.app);
      serverSsl.listen(sslPort);
      //add error handler
      serverSsl.on("error", err => {
        this.handleErrors(err, sslPort);
      });
      //start listening on port
      serverSsl.on("listening", () => {
        console.log("Server Worker running on port: " + sslPort + "!");
        this.emit("listening_ssl", sslPort);
      });
    }
  }

  /**
   * Controla los posibles errores de formato en el puerto
   * @param val
   * @returns {*}
   */
  normalizePort(val) {
    let port = parseInt(val, 10);
    if (isNaN(port)) {
      //named pipe
      return val;
    }
    if (port >= 0) {
      //port number
      return port;
    }
    return false;
  }
  /**
   * Gestiona los errores en el listen del servidor
   */
  handleErrors(error, port) {
    if (error.syscall !== "listen") {
      throw error;
    }
    let bind = typeof port === "string" ? "Pipe " + port : "Port " + port;

    //handle specific listen errors with friendly messages
    switch (error.code) {
      case "EACCES":
        console.error(bind + " requires elevated privileges");
        process.exit(1);
        break;
      case "EADDRINUSE":
        console.error(bind + " is already in use");
        process.exit(1);
        break;
      default:
        throw error;
    }
  }
}

/**
 * Clase encargada de la generacion de eventos.
 */
class EventHandler extends events.EventEmitter {
  constructor(app) {
    super();
    this.messages = new ClusterMessages__default["default"]();
    this.app = app; //Se recibe el singleton App para evitar referencias cruzadas

    if (cluster__default["default"].isWorker) {
      // Levanto, en los worker, la escucha para recibir los eventos en broadcast de los demas hilos
      this.messages.on("event", (msg, callback) => {
        if (msg && msg.event && process.pid !== msg.props.owner) {
          if (process.env.DEBUG_EVENTS == true) {
            console.debug(`Receiving broadcast ${msg.event} - ${process.pid}`);
          }
          super.emit(msg.event, {
            ...msg.props
          }, callback);
        }
      });
    }
  }

  /**
   * Sobreescribir el emitter para notificar a los hijos
   *
   * @param {*} evt
   * @param {*} props
   */
  emit(evt, props, callback) {
    //Desencadenar en local
    super.emit(evt, props, callback);
    if (evt && props && cluster__default["default"].isWorker && process.pid !== props.owner) {
      if (process.env.DEBUG_EVENTS == true) {
        console.debug(`${evt} -> Firing from ${process.pid} to master`);
      }
      if (!props) {
        props = {};
      }
      props.owner = process.pid;
      this.messages.send("event", {
        event: evt,
        props: {
          ...props
        }
      }, callback);
    }
    if (evt && props && cluster__default["default"].isPrimary && this.app && this.app.server && this.app.server.workers) {
      if (process.env.DEBUG_EVENTS == true) {
        console.debug(`${evt} -> Firing from master to workers`);
      }
      this.messages.send("event", {
        event: evt,
        props: {
          ...props
        }
      }, callback);
    }
  }
}

const {
  configure,
  getLogger
} = log4js__default["default"];
const exists = async f => await promises.stat(f).then(() => true).catch(() => false);
class Logger {
  static async configure() {
    let fileName = "log4js.json";

    // Si no existe el archivo log4js.json, se busca log4js.config.json
    if (!(await exists(path__default["default"].resolve(process.cwd(), fileName)))) {
      fileName = "log4js.config.json";
    }
    const json = await promises.readFile(path__default["default"].resolve(process.cwd(), fileName), "utf8");
    configure(JSON.parse(json));

    //Nota para el futuro:
    // Esto sobreescribe los metodos de console.log
    // Es necesario que la sitaxis se mantenga tal cual....
    (() => {
      const log_logger = getLogger("log");
      const error_logger = getLogger("error");
      const debug_logger = getLogger("debug");
      console.log = function () {
        let args = Array.prototype.slice.call(arguments);
        // log.apply(this, args);
        log_logger.info(...args);
      };
      console.error = function () {
        let args = Array.prototype.slice.call(arguments);
        // error.apply(this, args);
        error_logger.error(...args);
      };
      console.info = function () {
        let args = Array.prototype.slice.call(arguments);
        // info.apply(this, args);
        log_logger.info(...args);
      };
      console.debug = function () {
        /*if (global.settings.debug.value) {*/
        let args = Array.prototype.slice.call(arguments);
        // debug.apply(this, [args[1], args[2]]);
        debug_logger.debug(...args);
      };
      console.custom = function (logger, level, message) {
        const custom_logger = getLogger(logger);
        if (typeof custom_logger[level] === "function") {
          custom_logger[level](message);
        } else {
          custom_logger.info(message);
        }
      };
    })();
  }
}

class AuthController {
  constructor(publicPathsList, AuthHandler) {
    this.router = express__default["default"].Router();
    this.publicPathsList = [...publicPathsList, "/login"];
    this.AuthHandler = AuthHandler;
  }
  configure() {
    const exAsync = Utils.expressHandler();
    this.router.use(exAsync((...args) => this.check(...args)));
    this.router.post("/login", exAsync((...args) => this.loginPost(...args)));
    this.router.post("/logout", exAsync((...args) => this.logout(...args)));
    return this.router;
  }

  /**
   * Controla que los usuarios tengan sesion para acceder a los metodos privados de la API
   *
   * @param {*} request
   * @param {*} response
   * @param {*} next
   */
  async check(request, response, next) {
    try {
      const requestPath = url__default["default"].parse(request.originalUrl || request.url || "").pathname || "";

      //Rutas ublicas
      for (let path of this.publicPathsList) {
        const {
          regexp
        } = pathToRegexp.pathToRegexp(path);
        if (regexp.exec(requestPath) !== null) {
          return next();
        }
      }
      if (await this.AuthHandler.check(request)) {
        return next();
      }
      return response.status(403).json(new JsonResponse(false, null, "Forbidden").toJson());
    } catch (ex) {
      console.error(ex);
      return response.status(403).json(new JsonResponse(false, null, "Forbidden").toJson());
    }
  }

  /**
   * Valida los credenciales de un usuario
   *
   * TODO logger console.custom("access", INFO);
   *
   * @param {*} request
   * @param {*} response
   */
  async loginPost(request, response) {
    if (request.body.username) {
      try {
        let data = await this.AuthHandler.validate(request, request.body.username, request.body.password);
        if (data) {
          return response.status(200).json(new JsonResponse(true, data).toJson());
        }
        return response.status(401).json(new JsonResponse(false, null, "Unauthorized - Incorrect credentials").toJson());
      } catch (ex) {
        console.error(ex);
        return response.status(401).json(new JsonResponse(false, null, "Unauthorized - Error, check log").toJson());
      }
    }
    return response.status(401).json(new JsonResponse(false, null, "Unauthorized - Missing parameters").toJson());
  }

  /**
   * Cierra la sesion del usuario
   *
   * @param {*} request
   * @param {*} response
   */
  async logout(request, response) {
    if (this.AuthHandler.logout) {
      //Depende de que el authHandler implementado pueda realizar esta accion
      try {
        await this.AuthHandler.logout(request);
        return response.status(200).json(new JsonResponse(true).toJson());
      } catch (ex) {
        console.error(ex);
        return response.status(500).json(new JsonResponse(false, null, ex).toJson());
      }
    }
    return response.status(200).json(new JsonResponse(true).toJson());
  }
}

class IAuthHandler {
  constructor() {
    if (!this.check) {
      throw new Error("AuthHandler must have 'check' vethod");
    }
    if (!this.validate) {
      throw new Error("AuthHandler must have 'validate' vethod");
    }
    // logout method is optional
  }
}

class JwtAuthHandler extends IAuthHandler {
  constructor(UserDao) {
    super();
    this.tokenGenerator = new TokenGenerator(process.env.JWT_SECRET, {
      audience: process.env.JWT_AUDIENCE,
      issuer: process.env.JWT_ISSUER,
      subject: process.env.JWT_SUBJECT,
      algorithm: process.env.JWT_ALGORITHM,
      expiresIn: process.env.JWT_EXPIRES
    });
    if (!UserDao) {
      throw new Error("Need 'UserDao' for user validation. Create 'UserDao' class extending 'IUserDao'");
    }
    this.userDao = UserDao;
  }

  /**
   * Metodo encargado de realizar la comprobacion para validar si la sesion del usuario es válida
   * 
   * @param {*} request 
   */
  async check(request) {
    if (request.headers.authorization) {
      const token = (request.headers.authorization || '').split(' ')[1] || '';
      if (!token) {
        console.error("Token needed");
        return false;
      }
      try {
        var decoded = this.tokenGenerator.verify(token);
        const {
          sub,
          username,
          exp
        } = decoded;
        if (!sub || !username || moment__default["default"](exp).isAfter(new Date())) {
          return false;
        }

        //Si la sesion es valida, lo introducimos en el contexto de la solicitud
        request.session = {
          ...request.session,
          ...decoded
        };
        return true;
      } catch (ex) {
        console.error(ex);
        return false;
      }
    }
    return false;
  }

  /**
   * Método encargado de realizar la validación de un usuario. Utiliza IUserDao como interfaz para la realización de la query a BD.
   * 
   * @param {*} username 
   * @param {*} password 
   */
  async validate(request, username, password) {
    const user = await this.userDao.findByUsername(username);
    if (user && user.username === username && (await Utils.verifyPassword(password, user.password))) {
      return this.tokenGenerator.sign(lodash__default["default"].omit(user, ['password']));
    }
    return false;
  }
}

/**
 * Necesario:
 *  Instalar -->   express-session y algun session store
 * 
 *  Mas info: https://www.npmjs.com/package/express-session
 * 
 *  App.customizeExpress = () => {
       this.app.use(session({
            secret: 'keyboard cat',
            resave: false,
            saveUninitialized: true,
            cookie: { secure: true }
        }));
    }
 */

class CookieAuthHandler extends IAuthHandler {
  constructor(UserDao) {
    super();
    if (!UserDao) {
      throw new Error("Need 'UserDao' for user validation. Create 'UserDao' class extending 'IUserDao'");
    }
    this.userDao = UserDao;
  }

  /**
   * Metodo encargado de realizar la comprobacion para validar si la sesion del usuario es válida
   *
   * @param {*} request
   */
  async check(request) {
    if (request.headers.authorization) {
      //Si se recibe por Auth Basic
      const token = (request.headers.authorization || "").split(" ")[1] || "";
      const creds = Buffer.from(token, "base64").toString().split(":");
      const login = creds[0];
      const password = creds[1];
      if (!(await this.validate(request, login, password))) {
        return false;
      }
      return true;
    }
    if (request.session && request.session.username) {
      //Si hay sesion almacenada
      return true;
    }
    return false;
  }

  /**
   * Método encargado de realizar la validación de un usuario. Utiliza IUserDao como interfaz para la realización de la query a BD.
   *
   * @param {*} username
   * @param {*} password
   */
  async validate(request, username, password) {
    const user = await this.userDao.findByUsername(username);
    if (user && user.username === username && (await Utils.verifyPassword(password, user.password))) {
      const userInfo = lodash__default["default"].omit(user, ["id", "password"]);
      for (let key in userInfo) {
        request.session[key] = userInfo[key];
      }
      if (lodash__default["default"].has(user, "id")) {
        request.session.userId = user.id;
      }
      return true;
    }
    return false;
  }

  /**
   *
   * @param {*} request
   */
  logout(request) {
    return new Promise(resolve => {
      if (request.session) {
        request.session.destroy(resolve);
      }
    });
  }
}

class KnexConnector {
  init(config) {
    /**
     * References the current connection of the app
     * @type {Knex}
     * @public
     */
    this.connection = Knex__default["default"](config);
  }

  /**
   * Configura de forma global los aliases de las columnas para utilizar en FQL.
   * 
   * La estructura es 
   * {
          "table1": {
              "alias1": "column1",
              "alias2": "column2"
          },
          "table2": {
              "alias1": "column1"
          }
      }
   *
   * @param {*} aliases 
   */
  setColumnAliases(aliases) {
    this.columnAliases = aliases;
  }
  test() {
    return this.connection.raw('select 1+1 as result');
  }
}
var KnexConnector$1 = new KnexConnector();

class KnexFilterParser {
  /**
   *
   * @param {*} builder
   * @param {*} string
   * @returns
   */
  static parseQueryString(builder, string, tableName) {
    const options = {
      allowGlobalSearch: true,
      caseInsensitive: true
    };
    //Agregar los aliases en caso de que se hayan configurado de forma global
    if (KnexConnector$1.columnAliases && KnexConnector$1.columnAliases[tableName]) {
      options.aliases = KnexConnector$1.columnAliases[tableName];
    }
    //Options
    if (KnexConnector$1.caseInsensitive !== undefined) {
      options.caseInsensitive = KnexConnector$1.caseInsensitive;
    }
    if (KnexConnector$1.allowGlobalSearch !== undefined) {
      options.allowGlobalSearch = KnexConnector$1.allowGlobalSearch;
    }
    const parser = new fqlParser.FQLParser(options);
    const data = parser.parse(string);
    return new fqlParser.KnexParser(tableName).toKnex(builder, data);
  }

  /**
   * Convierte un objeto clave valor en un conjunto de filtros.
   *
   * - Filtro estandar:
   *    filters: {
   *       "column": "value" -> filtro generico exact
   *    }
   * - Filtro Objeto:
   *    filters:{
   *       "column": {
   *       "type": "date|between|exists|notexists|greater|greaterEq|less|lessEq|exact|exactI|not|null|notnull|like|likeI"
   *       "start": "xxx", //inicio de rango para el filtro de date y between
   *       "end": "xxx", //fin de rango para el filtro date y between
   *       "value": "xxx" //valor a utilizar para el resto de filtros
   *     }
   * }
   *  - Filtro Lista:
   *     filters: {
   *       "column": [1, 2, 3]
   *     }
   *    Filtro de tipo IN, todos los elementos que coincidan
   *
   * - Definicion de tipos:
   *    date: filtro de fechas desde y hasta
   *    between: filtro entre dos valores concretos
   *    exists: busca si existe la propiedad
   *    notexists: busca si existe la propiedad
   *    greater: mayor que
   *    greaterEq: mayor o igual que
   *    less: menor que
   *    lessEq: menor o igual que
   *    exact: valor exacto
   *    exactI: valor exacto ignorando mayusculas y minusculas
   *    not: distinto de
   *    null: igual a null
   *    notnull: distinto de null
   *    like: filtro like
   *    likeI: filtro like ignorando mayusculas y minusculas
   */
  static parseFilters(builder, filter, tableName) {
    let query = builder;
    for (let prop in filter) {
      let elm = filter[prop];
      if (typeof elm === "object") {
        switch (elm.type) {
          case "fql":
            query = KnexFilterParser.parseQueryString(query, elm.value, tableName);
            break;
          case "date":
          case "between":
            if (elm.start && elm.end) {
              query = query.whereBetween(prop, [elm.start, elm.end]);
            }
            if (elm.start && !elm.end) {
              query = query.where(prop, ">=", elm.start);
            }
            if (!elm.start && elm.end) {
              query = query.where(prop, ">=", elm.end);
            }
            break;
          case "dateraw":
          case "betweenraw":
            if (elm.start && elm.end) {
              query = query.whereRaw(`${prop} BETWEEN ? AND ?`, [elm.start, elm.end]);
            }
            if (elm.start && !elm.end) {
              query = query.whereRaw(`${prop} >= ?`, [elm.start]);
            }
            if (!elm.start && elm.end) {
              query = query.whereRaw(`${prop} >= ?`, [elm.end]);
            }
            break;
          case "jsonb":
            query = query.whereRaw(`${prop} ILIKE ?`, ["%" + elm.value + "%"]);
            break;
          case "full-text-psql":
            query = query.whereRaw(`to_tsvector(${prop}::text) @@ to_tsquery(?)`, [elm.value]);
            break;
          case "greater":
          case "greaterraw":
            query = query.whereRaw(`${prop} > ?`, [elm.value]);
            break;
          case "greaterEq":
          case "greaterEqraw":
            query = query.whereRaw(`${prop} >= ?`, [elm.value]);
            break;
          case "less":
          case "lessraw":
            query = query.whereRaw(`${prop} < ?`, [elm.value]);
            break;
          case "lessEq":
          case "lessEqraw":
            query = query.whereRaw(`${prop} <= ?`, [elm.value]);
            break;
          case "exists":
            query = query.whereExists(prop);
            break;
          case "notexists":
            query = query.whereNotExists(prop);
            break;
          case "exact":
          case "exactraw":
            query = query.whereRaw(`${prop} = ?`, [elm.value]);
            break;
          case "in":
            let propComplex = prop;
            if (propComplex.includes(",")) {
              propComplex = prop.split(",");
            }
            if (!Array.isArray(elm.value) && elm.value != undefined) {
              query = query.whereIn(propComplex, elm.value.split(","));
            } else {
              if (elm.value != undefined) {
                query = query.whereIn(propComplex, elm.value);
              }
            }
            break;
          case "inraw":
            if (!Array.isArray(elm.value) && elm.value != undefined) {
              query = query.whereRaw(`${prop} IN (?)`, [elm.value.split(",").map(e => `'${e}'`).join(",")]);
            } else {
              if (elm.value != undefined) {
                query = query.whereRaw(`${prop} IN (?)`, [elm.value.map(e => `'${e}'`).join(",")]);
              }
            }
            break;
          case "not":
          case "notraw":
            query = query.whereRaw(`${prop} != ?`, [elm.value]);
            break;
          case "like":
          case "likeraw":
            let value_likeraw = Utils.replaceAll(elm.value, "*", "%");
            query = query.whereRaw(` ${prop} LIKE ?`, [value_likeraw]);
            break;
          case "notlike":
          case "notlikeraw":
            let value_nolikeraw = Utils.replaceAll(elm.value, "*", "%");
            query = query.whereRaw(` ${prop} NOT LIKE ?`, [value_nolikeraw]);
            break;
          case "likeI":
            let value_rawilike = Utils.replaceAll(elm.value, "*", "%");
            query = query.whereRaw(` ${prop} ILIKE ?`, [value_rawilike]);
            break;
          case "notlikeI":
            let value_notrawilike = Utils.replaceAll(elm.value, "*", "%");
            query = query.whereRaw(` ${prop} NOT ILIKE ?`, [value_notrawilike]);
            break;
          case "null":
          case "nullraw":
            query = query.whereRaw(`${prop} is NULL`);
            break;
          case "notnull":
          case "notnullraw":
            query = query.whereRaw(`${prop} is not NULL`);
            break;
          case "any":
            query = query.whereRaw(`? = ANY(?)`, [elm.value, prop]);
            break;
        }
      } else {
        //Si el valor no es un objeto se devuelve
        query = query.where(prop, elm);
      }
    }

    // console.log(query.toSQL());
    return query;
  }

  /**
   * Conversion de un objeto {property: XX, direction: ASC|DESC - ascend|descend} a un ORDER BY
   *
   * @param {*} sorts
   */
  static parseSort(sort) {
    if (!sort.field || !sort.direction) {
      return 1;
    }
    let direction = "ASC";
    if (sort.direction === "descend") {
      direction = "DESC";
    }
    return sort.field + " " + direction;
  }
}

/**
 * Crear un dao con los métodos básicos
 */
class BaseKnexDao {
  constructor() {
    this.tableName = "";
  }
  loadAllData(start, limit) {
    return KnexConnector$1.connection.select("*").from(this.tableName).limit(limit || 10000).offset(start);
  }
  async loadFilteredData(filters, start, limit) {
    let sorts = 1;
    if (filters.sort) {
      sorts = KnexFilterParser.parseSort(filters.sort);
    }
    return KnexConnector$1.connection.from(this.tableName).where(builder => KnexFilterParser.parseFilters(builder, lodash__default["default"].omit(filters, ["sort", "start", "limit"]), this.tableName)).orderByRaw(sorts).limit(limit).offset(start);
  }
  async countFilteredData(filters) {
    let data = await KnexConnector$1.connection.from(this.tableName).where(builder => KnexFilterParser.parseFilters(builder, lodash__default["default"].omit(filters, ["sort", "start", "limit"]), this.tableName)).count("id", {
      as: "total"
    });
    return data && data[0].total;
  }
  async loadById(objectId) {
    const data = await KnexConnector$1.connection.from(this.tableName).where("id", objectId);
    if (data && data[0]) {
      return data[0];
    }
    return null;
  }
  save(object) {
    return KnexConnector$1.connection.from(this.tableName).insert(object).returning("*");
  }
  update(objectId, newObject) {
    return KnexConnector$1.connection.from(this.tableName).where("id", objectId).update(newObject).returning("*");
  }
  async delete(objectId) {
    const existing = await this.loadById(objectId);
    if (!existing) {
      throw "NotFound";
    }
    return KnexConnector$1.connection.from(this.tableName).where("id", objectId).delete();
  }
}

class IUserDao extends BaseKnexDao {
  constructor(tableName) {
    super(tableName);
    if (!this.findByUsername) {
      throw new Error("AuthHandler must have 'findByUsername' method");
    }
  }
}

class BaseController {
  constructor() {
    this.router = express__default["default"].Router();
    this.routes = {};
    //Example routes shorthand
    /*
     {
        "/": {
            "get": this.listEntidad.bind(this),
            "post": this.listEntidad.bind(this)
        }
     } 
     */
  }
  configure(entity, config) {
    if (!entity) {
      return this.router;
    }
    const exAsync = Utils.expressHandler();
    this.router.get(`/${entity}`, exAsync((...args) => this.listEntidad(...args)));
    this.router.post(`/${entity}/list`, exAsync((...args) => this.listEntidad(...args)));
    this.router.get(`/${entity}/:id`, exAsync((...args) => this.getEntidad(...args)));
    this.router.post(`/${entity}`, exAsync((...args) => this.saveEntidad(...args)));
    this.router.put(`/${entity}/:id`, exAsync((...args) => this.updateEntidad(...args)));
    this.router.delete(`/${entity}/:id`, exAsync((...args) => this.deleteEntidad(...args)));
    this.service = config.service;
    this.table = config.table;
    this.schema = config.schema;
    return this.router;
  }

  /**
   * Lista entidades en la aplicacion, es posible enviarle parametros de filtrado.
   *
   *
   * @api {post} /:entidad/list Listar entidades
   * @apiName Listar entidades
   * @apiGroup Comun
   * @apiPermission Auth Basic username:pwd
   * @apiParam {Number} id entidades unique ID.
   *
   * @apiSuccess {Boolean} success
   * @apiSuccess {Object[]} data  dataObject
   */
  async listEntidad(request, response, next) {
    try {
      let service = new this.service(null, this.table);
      let filters = request.method === "POST" ? request.body : request.query && request.query.filters ? JSON.parse(request.query.filters) : {};
      let data = await service.list(filters, filters.start, filters.limit);
      let jsRes = new JsonResponse(true, data.data, null, data.total);
      response.json(jsRes.toJson());
    } catch (e) {
      next(e);
    }
  }
  /**
   *Obtiene un elemento concreto mediante su identificador
   *
   *
   * @api {get} /:entidad/:id Obtener entidad
   * @apiName Obtener entidad
   * @apiGroup Comun
   * @apiPermission Auth Basic username:pwd
   * @apiParam {Number} id entidades unique ID.
   *
   * @apiSuccess {Boolean} success
   * @apiSuccess {Object[]} data  dataObject
   */
  async getEntidad(request, response, next) {
    try {
      let service = new this.service(null, this.table);
      let data = await service.loadById(request.params.id);
      let jsRes = new JsonResponse(true, data);
      let code = 200;
      if (data == null) {
        code = 404;
        let message = "Element not found";
        jsRes = new JsonResponse(false, null, message, 0);
      }
      response.status(code).json(jsRes.toJson());
    } catch (e) {
      console.error(e);
      let message = "";
      if (e.code == "22P02") {
        //PostgreSQL error Code form string_to_UUID
        message = "Expected uiid";
      }
      let jsRes = new JsonResponse(false, null, message, 0);
      response.status(400).json(jsRes.toJson());
    }
  }

  /**
   * Almacena un elemento en BD
   *
   *
   * @api {post} /:entidad/:id Crear entidad
   * @apiName Crear entidad
   * @apiGroup Comun
   * @apiPermission Auth Basic username:pwd
   * @apiParam {Number} id entidades unique ID.
   *
   * @apiSuccess {Boolean} success
   * @apiSuccess {Object[]} data  dataObject
   */
  async saveEntidad(request, response, next) {
    try {
      let service = new this.service(null, this.table);
      let requestBody = request == null ? void 0 : request.body;
      if (this.schema) {
        var _this$schema;
        requestBody = await ((_this$schema = this.schema) == null ? void 0 : _this$schema.validate(request == null ? void 0 : request.body));
      }
      let data = await service.save(requestBody);
      let jsRes = new JsonResponse(true, data && data[0] || {
        id: request.body.id
      });
      response.setHeader("Location", `/entity/${jsRes.data.id}`);
      response.status(201).json(jsRes.toJson());
    } catch (e) {
      next(e);
    }
  }

  /**
   * Almacena un elemento en BD
   *
   *
   * @api {put} /:entidad/:id Actualizar entidad
   * @apiName Actualizar entidad
   * @apiGroup Comun
   * @apiPermission Auth Basic username:pwd
   * @apiParam {Number} id entidades unique ID.
   *
   * @apiSuccess {Boolean} success
   * @apiSuccess {Object[]} data  dataObject
   */
  async updateEntidad(request, response, next) {
    try {
      let service = new this.service(null, this.table);
      let requestBody = request == null ? void 0 : request.body;
      if (this.schema) {
        var _this$schema2;
        requestBody = await ((_this$schema2 = this.schema) == null ? void 0 : _this$schema2.validate(request == null ? void 0 : request.body));
      }
      let data = await service.update(request.params.id, requestBody);
      let jsRes = new JsonResponse(true, data && data[0] || {
        id: request.body.id
      });
      response.json(jsRes.toJson());
    } catch (e) {
      next(e);
    }
  }

  /**
   * Elimina un elemento correspondiente al identificador recibido
   *
   *
   * @api {delete} /:entidad/:id/delete Delete entidad
   * @apiName Eliminar entidad
   * @apiGroup Comun
   * @apiPermission Auth Basic username:pwd
   * @apiParam {Number} id entidades unique ID.
   *
   * @apiSuccess {Boolean} success
   * @apiSuccess {Object[]} data  dataObject
   */
  async deleteEntidad(request, response, next) {
    try {
      let service = new this.service(null, this.table);
      let data = await service.delete(request.params.id);
      let jsRes = new JsonResponse(true, data);
      response.status(204).json(jsRes.toJson());
    } catch (e) {
      console.error(e);
      if (e == "NotFound") {
        let message = "Element not found";
        let jsRes = new JsonResponse(false, null, message, 0);
        response.status(404).json(jsRes.toJson());
      } else {
        next(e);
      }
    }
  }
}

class BaseService {
  constructor(cls, table) {
    if (cls) {
      this.dao = new cls();
    } else {
      this.dao = new BaseKnexDao(); //El sistema por defecto utiliza knex, si se pasa un dao personalizado se puede sobreescribir este comportamiento
    }
    if (table) {
      this.dao.tableName = table;
    }
  }
  /**
   * Obtencion de una lista de elementos.
   *
   * filters, es opcional. Si no se pasan se devuelve lo que hay ;
   */
  async list(filters, start, limit) {
    //Pagination
    const st = start || 0;
    const lm = limit || 1000; //Default limit

    let response = {};
    response.total = await this.dao.countFilteredData(filters, st, lm);
    if (filters && Object.keys(filters).length !== 0) {
      let filteredData = await this.dao.loadFilteredData(filters, st, lm);
      response.data = filteredData;
      return response;
    }
    response.data = await this.dao.loadAllData(start, limit);
    return response;
  }

  /**
   * Obtencion de un elemento mediante su identificador
   */
  loadById(id) {
    return this.dao.loadById(id);
  }
  /**
   * Metodo de creacion.
   *
   * Si el identificador se pasa como undefined se creara un nuevo elemento,
   * sino se modifica el correspondiente.
   */
  save(data) {
    //Create
    return this.dao.save(data);
  }
  /**
   * Metodo de creacion.
   *
   * Si el identificador se pasa como undefined se creara un nuevo elemento,
   * sino se modifica el correspondiente.
   */
  update(id, data) {
    if (id) {
      //Update
      return this.dao.update(id, data);
    }
  }
  /**
   * Metodo de eliminado.
   *
   * El identificador es obligatorio para poder localizar el elemento a eliminar.
   */
  delete(id) {
    if (id) {
      return this.dao.delete(id);
    }
  }
}

/**
 * Extra puede ser un array de objetos con la siguiente estructura:
 *
 * {
 *  "key": "c",
 *  "alias": "config",
 *  "describe": "Configuración",
 *  "fn": function(argv) { },
 *  "nargs": 0,
 *  "required": true
 * }
 * @param {*} extra
 * @returns
 */
async function Runtime(extra) {
  const cfg = yargs__default["default"](helpers.hideBin(process.argv)).usage(`Como usar: 
            node $0 [options] 
            
            ** Si no se especifican parámetros el servidor arrancará normalmente. **`).alias("g", "generateKeys").describe("g", "Genera unas claves para la aplicación").alias("c", "encrypt").describe("c", "Cifra el String proporcionado con CRYPT_SECRET (para contraseñas, --hashPassword)").nargs("c", 1).describe("hashPassword", "Calcula el hash de la contraseña proporcionada para guardarla en BD").nargs("hashPassword", 1).help("h").alias("h", "help");
  let demand = [];
  if (extra) {
    for (const param of extra) {
      cfg.alias(param.key, param.alias);
      if (param.describe) {
        cfg.describe(param.key, param.describe);
      }
      if (param.nargs !== 0) {
        cfg.nargs(param.key, param.nargs);
      }
      if (param.boolean) {
        cfg.boolean(param.key);
      }
      if (param.choices) {
        cfg.choices(param.key, param.choices);
      }
      if (param.required) {
        demand.push(param.key);
      }
    }
  }
  if (demand.length !== 0) {
    cfg.demandOption(demand);
  }
  const argv = cfg.argv;
  //Parámetro para no arrancar el servidor y generar las claves JWT
  if (argv.generateKeys) {
    console.log("Generando claves para encriptación:");
    console.log(Utils.generateKeys());
    return process.exit(1);
  }
  if (argv.encrypt) {
    console.log("Resultado encryptación:");
    console.log(Utils.encrypt(String(argv.encrypt)));
    return process.exit(1);
  }
  if (argv.hashPassword) {
    console.log("Hash de la contraseña:");
    console.log(await Utils.hashPassword(String(argv.hashPassword)));
    return process.exit(1);
  }
  if (extra) {
    for (const param of extra) {
      if (argv[param.key]) {
        await param.fn(argv);
        return process.exit(1);
      }
    }
  }
}

const banner = `
Created With LISCO!
          @              @@@@           @@@ @@@@   
         @@@@          @@@@@@@         @@@@@@@@    
      @@@   @@@@@@@@@@@@    @@@@@@@@     @@@@      
     @@@                         @@@@@  @@@@       
    @@@@   @@              @@      @@@@@@@@        
    @@@   @@@              @@@       @@@@          
   @@@@       @@@@@@@@@@@             @@@          
   @@@     @@@@  @@ @@@  @@@          @@@         
    @@@    @@@  @@@@@@@  @@@         @@@          
     @@@@     @@@@@@@@@            @@@@            
       @@@@@@               @@@@@@@@               
            @@@@@@@@@@@@@@@@  @@@@                 
            @@@   @@@   @@@@  @@@@                 
            @@@   @@@   @@@@  @@@@                 
`;
const showBanner = () => {
  //TODO evitar lanzar el banner en modo cluster en los nodos hijos
  if (process.env.DISABLE_BANNER != "true") {
    console.log(banner);
  }
};

class App {
  constructor() {
    this.serverClass = Server;
    this.clusterClass = ClusterServer;
  }

  /**
   * Inicializa la runtime de la aplicación para poder recibir parámetros por consola y generar claves.
   * @returns
   */
  runtime(extra) {
    return Runtime(extra);
  }

  /**
   * Initializa las configuraciones para la app
   *
   */
  async init(serverConfig) {
    showBanner();
    if (process.env.DISABLE_LOGGER != "true") {
      await Logger.configure();
    }

    //Instanciar la clase server
    const server = new this.serverClass(serverConfig, this.statics, this.routes, this.ioroutes);
    if (this.customizeExpress) {
      server.customizeExpress = this.customizeExpress;
    }
    if (this.beforeListen) {
      server.beforeListen = this.beforeListen;
    }
    if (this.afterListen) {
      server.afterListen = this.afterListen;
    }

    /**
     * Gestor de eventos
     * @type {EventHandler}
     * @public
     */
    this.events = new EventHandler(this);

    /**
     * Gestor de traducciones
     * @type {I18nLoader}
     * @public
     */
    this.i18n = new I18nLoader(serverConfig == null ? void 0 : serverConfig.disableI18nWatcher);
    await this.i18n.load();
    /**
     * Servidor actual
     * @type {ClusterServer}
     * @public
     */
    this.server = new this.clusterClass(this);
    this.server.setServerCls(server);
    this.server.executeOnlyMain = () => {
      if (this.executeOnlyMain) this.executeOnlyMain();
      if (process.env.REPL_ENABLED == "true") {
        this.startRepl();
      }
    };
  }

  /**
   * Ejecuta el servidor con la configuracion de #init()
   */
  async start() {
    if (!this.server) {
      throw new Error("Call init first");
    }
    await this.server.start();
  }

  /**
   * Inicia el server replify para poder conectar terminales remotas
   *
   *
   * Para que arranque es necesario especificar REPL_ENABLED en el archivo .env
   */
  startRepl() {
    try {
      net__default["default"].createServer(socket => {
        const remote = repl__default["default"].start({
          prompt: "lisco::remote> ",
          input: socket,
          output: socket,
          terminal: true,
          useColors: true,
          preview: false
        });
        remote.context.app = this;
        remote.context.Utils = Utils;
        remote.context.db = KnexConnector$1.connection;
        remote.on("exit", socket.end.bind(socket));
      }).listen(process.env.REPL_PORT || 5001);
    } catch (e) {
      console.log("Remote REPL Conn: " + e);
    }
    console.log(`Remote REPL started on port ${process.env.REPL_PORT || 5001}`);
  }
}
var App$1 = new App();

exports.App = App$1;
exports.AuthController = AuthController;
exports.BaseController = BaseController;
exports.BaseKnexDao = BaseKnexDao;
exports.BaseService = BaseService;
exports.ClusterServer = ClusterServer;
exports.CookieAuthHandler = CookieAuthHandler;
exports.EventHandler = EventHandler;
exports.I18nLoader = I18nLoader;
exports.IAuthHandler = IAuthHandler;
exports.IUserDao = IUserDao;
exports.JsonResponse = JsonResponse;
exports.JwtAuthHandler = JwtAuthHandler;
exports.KnexConnector = KnexConnector$1;
exports.KnexFilterParser = KnexFilterParser;
exports.Logger = Logger;
exports.Server = Server;
exports.TokenGenerator = TokenGenerator;
exports.Utils = Utils;
//# sourceMappingURL=lisco.cjs.map
