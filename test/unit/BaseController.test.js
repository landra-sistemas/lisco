import { expect } from "chai";
import { BaseController } from "../../src/index.js";

const fakeResponse = () => {
    const res = { headers: {} };
    res.status = (code) => ((res.code = code), res);
    res.json = (payload) => ((res.payload = payload), res);
    res.setHeader = (name, value) => (res.headers[name] = value);
    return res;
};

const controllerWith = (service) => {
    const controller = new BaseController();
    controller.configure("thing", { service, table: "thing" });
    return controller;
};

describe("BaseController", () => {
    it("#listEntidad responde 400 si los filtros GET no son JSON", async () => {
        const controller = controllerWith(class {});
        const res = fakeResponse();

        await controller.listEntidad({ method: "GET", query: { filters: "{bad" } }, res, () => {});

        expect(res.code).to.eq(400);
        expect(res.payload.success).to.eq(false);
    });

    it("#getEntidad pasa al manejador de errores lo que no es un id mal formado", async () => {
        const failure = new Error("connection refused");
        const controller = controllerWith(
            class {
                loadById() {
                    throw failure;
                }
            }
        );
        let forwarded;

        await controller.getEntidad({ params: { id: "1" } }, fakeResponse(), (e) => (forwarded = e));

        expect(forwarded).to.eq(failure);
    });

    it("#getEntidad responde 400 a un uuid mal formado", async () => {
        const controller = controllerWith(
            class {
                loadById() {
                    throw Object.assign(new Error("invalid input syntax for type uuid"), { code: "22P02" });
                }
            }
        );
        const res = fakeResponse();

        await controller.getEntidad({ params: { id: "x" } }, res, () => {});

        expect(res.code).to.eq(400);
        expect(res.payload.message).to.eq("Expected uiid");
    });

    it("#saveEntidad devuelve la cabecera Location con el prefijo y la entidad", async () => {
        const controller = controllerWith(
            class {
                save() {
                    return [{ id: 7 }];
                }
            }
        );
        const res = fakeResponse();

        await controller.saveEntidad({ baseUrl: "/api", body: { name: "x" } }, res, () => {});

        expect(res.code).to.eq(201);
        expect(res.headers.Location).to.eq("/api/thing/7");
    });
});
