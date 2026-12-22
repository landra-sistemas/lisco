import { expect } from "chai";
import { Server } from "../../src/index.js";

describe("Server", async () => {
    it("#constructs()", () => {
        const server = new Server();
        expect(server).not.to.be.null;
    });

    it("#initialize.order()", async () => {
        const calls = [];
        const server = new Server();

        server.config = () => {
            calls.push("config");
        };
        server.customizeExpress = async () => {
            calls.push("customizeExpress");
        };
        server.configureRoutes = async () => {
            calls.push("configureRoutes");
        };
        server.errorHandler = async () => {
            calls.push("errorHandler");
        };
        server.configureIoEvents = async () => {
            calls.push("configureIoEvents");
        };

        await server.initialize();

        expect(calls).to.deep.equal(["config", "customizeExpress", "configureRoutes", "errorHandler", "configureIoEvents"]);
    });
    it("#initializes()", () => {
        const statics = {
            "/temp": "/temp",
        };
        const server = new Server(statics, []);
        server.initialize();

        expect(server).not.to.be.null;
        expect(server.app).not.to.be.null;
        expect(server.app.statics).not.to.be.null;
        expect(server.statics).not.to.be.undefined;
    });
    it("#configures()", () => {
        const statics = {
            "/temp": "/temp",
        };
        const server = new Server();
        server.config(statics);

        expect(server).not.to.be.null;
        expect(server.app).not.to.be.null;
        expect(server.app.statics).not.to.be.null;
        expect(server.statics).to.be.undefined;
    });

    it("#configureRoutes()", () => {
        var tester;
        const route = {
            configure: () => {
                tester = "OK";
            },
        };
        const statics = {
            "/temp": "/temp",
        };
        const routes = [route];
        const server = new Server(statics, routes);
        server.configureRoutes(routes);

        expect(server).not.to.be.null;
        expect(server.app).not.to.be.null;
        expect(server.statics).not.to.be.null;
        expect(server.routes).not.to.be.null;
        expect(tester).not.to.be.null;
        expect(tester).to.eq("OK");
    });

    it("#emptyRoute.to.configureRoutes()", () => {
        var tester;
        const route = {
            configure: () => {
                tester = "OK";
                return () => {};
            },
        };
        const statics = {
            "/temp": "/temp",
        };
        const routes = [route, null];
        const server = new Server(statics, routes);
        server.configureRoutes(routes);

        expect(server).not.to.be.null;
        expect(server.app).not.to.be.null;
        expect(server.statics).not.to.be.null;
        expect(server.routes).not.to.be.null;
        expect(tester).not.to.be.null;
        expect(tester).to.eq("OK");
    });

    it("#configureIoEvents()", () => {
        const events = [];
        const handler = () => {};
        const server = new Server({}, null, [], { connected: handler });
        server.io = {
            on: (eventName, eventHandler) => {
                events.push({ eventName, eventHandler });
            },
        };

        server.configureIoEvents(server.ioevents);

        expect(events.length).to.eq(1);
        expect(events[0].eventName).to.eq("connected");
        expect(events[0].eventHandler).to.eq(handler);
    });

    it("#configureIoEvents#withoutEvents()", () => {
        const server = new Server({}, null, [], undefined);
        let called = false;
        server.io = {
            on: () => {
                called = true;
            },
        };

        server.configureIoEvents(server.ioevents);

        expect(called).to.eq(false);
    });

    it("#config#cors.express5()", () => {
        const server = new Server();

        server.config({
            cors: { origin: true, credentials: true },
            helmet: false,
            json: false,
            urlencoded: false,
            compression: false,
            fileupload: false,
        });

        expect(server.app).not.to.be.null;
    });

    it("#loadRoutes#legacyWildcardPath()", () => {
        const paths = [];
        const route = {
            routes: {
                "*": {
                    get: () => {},
                },
                "/*": {
                    get: () => {},
                },
            },
            configure: () => ({
                get: (path) => {
                    paths.push(path);
                },
            }),
        };

        const server = new Server();
        server.loadRoutes({ use: () => {} }, [route]);

        expect(paths.length).to.eq(2);
        expect(paths[0]).to.be.instanceOf(RegExp);
        expect(paths[1]).to.be.instanceOf(RegExp);
        expect(paths[0].test("/any/path")).to.eq(true);
        expect(paths[1].test("/any/path")).to.eq(true);
    });

    it("#errorHandler()", () => {
        const server = new Server();
        let errorMiddleware = null;

        server.app.use = (middleware) => {
            errorMiddleware = middleware;
        };

        server.errorHandler();

        let code = null;
        let payload = null;
        const response = {
            status: (statusCode) => {
                code = statusCode;
                return {
                    json: (jsonPayload) => {
                        payload = jsonPayload;
                    },
                };
            },
        };

        errorMiddleware(new Error("boom"), {}, response, () => {});

        expect(code).to.eq(500);
        expect(payload.success).to.eq(false);
        expect(payload.message).to.eq("boom");
    });

    const runErrorHandler = (error) => {
        const server = new Server();
        let errorMiddleware = null;
        server.app.use = (middleware) => {
            errorMiddleware = middleware;
        };
        server.errorHandler();

        const result = {};
        errorMiddleware(error, {}, { status: (code) => ((result.code = code), { json: (payload) => (result.payload = payload) }) }, () => {});
        return result;
    };

    it("#errorHandler usa el status del error", () => {
        const notFound = runErrorHandler(Object.assign(new Error("No existe"), { status: 404 }));
        expect(notFound.code).to.eq(404);
        expect(notFound.payload.message).to.eq("No existe");

        expect(runErrorHandler(Object.assign(new Error("too large"), { statusCode: 413 })).code).to.eq(413);
        expect(runErrorHandler(Object.assign(new Error("x"), { status: 200 })).code).to.eq(500);
        expect(runErrorHandler(Object.assign(new Error("invalid"), { name: "ValidationError" })).code).to.eq(400);
    });

    it("#errorHandler no devuelve el SQL de los errores de base de datos", () => {
        const pg = runErrorHandler(Object.assign(new Error('select * from "rule" - column "x" does not exist'), { code: "42703", severity: "ERROR" }));
        expect(pg.code).to.eq(500);
        expect(pg.payload.message).to.eq("Database error");

        const sqlite = runErrorHandler(Object.assign(new Error("insert into `x` - SQLITE_ERROR: no such column"), { code: "SQLITE_ERROR", errno: 1 }));
        expect(sqlite.payload.message).to.eq("Database error");

        expect(runErrorHandler(Object.assign(new Error("Licencia caducada"), { code: "EXPIRED" })).payload.message).to.eq("Licencia caducada");
        expect(runErrorHandler(Object.assign(new Error("ENOENT: no such file"), { code: "ENOENT", errno: -2 })).payload.message).to.eq("ENOENT: no such file");
    });

    // describe('#error()', () => {
    //     console.error('err');
    // })
});
