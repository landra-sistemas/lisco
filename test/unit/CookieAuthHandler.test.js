import { expect } from "chai";
import { CookieAuthHandler, Utils } from "../../src/index.js";

const UserDao = {
    findByUsername: () => ({ username: "admin", password: "ee7646601f245dc9d098678949753e2e" }),
};

describe("CookieAuthHandler", () => {
    it("#constructs()", async () => {
        try {
            const handler = new CookieAuthHandler();
        } catch (ex) {
            expect(ex).not.to.be.undefined;
        }
    });

    it("#check#invalid()", async () => {
        const handler = new CookieAuthHandler(UserDao);

        let result = await handler.check({ headers: { authorization: "" } });

        expect(result).not.to.be.null;
        expect(result).to.be.false;
    });

    it("#check#invalid2()", async () => {
        const handler = new CookieAuthHandler(UserDao);

        let result = await handler.check({ headers: { authorization: "Basic YWRtaW46YWRtaW42=" } });

        expect(result).not.to.be.null;
        expect(result).to.be.false;
    });

    it("#check#valid()", async () => {
        const handler = new CookieAuthHandler(UserDao);

        let result = handler.check({ headers: { authorization: "Basic YWRtaW46YWRtaW4=" } });

        expect(result).not.to.be.null;
        expect(result).not.to.be.false;
    });

    it("#validate()", async () => {
        const handler = new CookieAuthHandler(UserDao);

        expect(await handler.validate({ session: {} }, "admin", "admin")).to.be.true;
        expect(await handler.validate({ session: {} }, "admin", "otra")).to.be.false;
    });

    it("#validate() con contraseña en hash", async () => {
        const password = await Utils.hashPassword("admin");
        const handler = new CookieAuthHandler({ findByUsername: () => ({ username: "admin", password }) });

        expect(await handler.validate({ session: {} }, "admin", "admin")).to.be.true;
        expect(await handler.validate({ session: {} }, "admin", "otra")).to.be.false;
    });
    it("#logout() sin sesión no deja la petición colgada", async () => {
        const handler = new CookieAuthHandler(UserDao);

        await handler.logout({});
    });

    it("#check() con Basic admite contraseñas con dos puntos", async () => {
        const password = await Utils.hashPassword("a:b");
        const handler = new CookieAuthHandler({ findByUsername: () => ({ username: "admin", password }) });
        const header = (pwd) => ({ headers: { authorization: "Basic " + Buffer.from("admin:" + pwd).toString("base64") }, session: {} });

        expect(await handler.check(header("a:b"))).to.eq(true);
        expect(await handler.check(header("a"))).to.eq(false);
    });
});
