import express from "express";
import { JsonResponse, Utils } from "../common/index.js";

import { pathToRegexp } from "path-to-regexp";

export default class AuthController {
    constructor(publicPathsList, AuthHandler) {
        this.router = express.Router();
        this.publicPathsList = [...publicPathsList, "/login"];
        this.publicPathRegexps = new Map();

        this.AuthHandler = AuthHandler;
    }

    configure() {
        const exAsync = Utils.expressHandler();
        this.router.use(exAsync((...args) => this.check(...args)));
        this.router.post(
            "/login",
            exAsync((...args) => this.loginPost(...args))
        );
        this.router.post(
            "/logout",
            exAsync((...args) => this.logout(...args))
        );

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
            const requestPath = new URL(request.originalUrl || request.url || "", "http://localhost").pathname;

            // Con prefix, el login es /<prefix>/login: request.path es relativo a donde está montado el router
            if (request.path === "/login") {
                return next();
            }

            //Rutas publicas
            for (let path of this.publicPathsList) {
                const regexp = this.publicPathRegexp(path);
                if (regexp && regexp.exec(requestPath) !== null) {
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
     * Compila una ruta pública una sola vez. Una ruta con sintaxis no válida para path-to-regexp (p. ej. `(.*)`)
     * se ignora con un error en el log, en vez de hacer fallar la comprobación de todas las peticiones.
     *
     * @param {string} path
     */
    publicPathRegexp(path) {
        if (!this.publicPathRegexps.has(path)) {
            let regexp = null;
            try {
                regexp = pathToRegexp(path).regexp;
            } catch (ex) {
                console.error(`Invalid public path "${path}", ignored: ${ex.message}`);
            }
            this.publicPathRegexps.set(path, regexp);
        }
        return this.publicPathRegexps.get(path);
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
