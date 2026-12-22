import { expect } from "chai";
import { I18nLoader } from "../../src/index.js";

describe("I18nLoader", () => {
    it("#load()", async () => {
        let i18n = new I18nLoader();
        await i18n.load();

        expect(i18n).not.to.be.undefined;
        expect(i18n.currentData).not.to.be.undefined;
        expect(i18n.currentData).to.be.an("object");
    });

    it("#load(unexisting)", async () => {
        let i18n = new I18nLoader();
        await i18n.load("ru");

        expect(i18n).not.to.be.undefined;
        expect(i18n.currentData.ru).to.be.undefined;
    });
    it("#translate()", async () => {
        let i18n = new I18nLoader();
        await i18n.load();

        let translated = await i18n.translate("test");

        expect(i18n).not.to.be.undefined;
        expect(i18n.currentData).not.to.be.undefined;
        expect(translated).not.to.be.undefined;
        expect(translated).to.eq("asdf");
    });

    it("#unexisting.translate()", async () => {
        let i18n = new I18nLoader();
        await i18n.load();

        let translated = await await i18n.translate("test2");

        expect(i18n).not.to.be.undefined;
        expect(i18n.currentData).not.to.be.undefined;
        expect(translated).not.to.be.undefined;
    });
    it("#load() no deja vigilantes de idiomas sin fichero ni los duplica", async () => {
        const i18n = new I18nLoader();
        await i18n.load("ru");
        await i18n.load("ru");
        expect(i18n.watcher.ru).to.be.undefined;

        await i18n.load("es");
        const watcher = i18n.watcher.es;
        await i18n.load("es");
        expect(watcher).to.exist;
        expect(i18n.watcher.es).to.eq(watcher);
        await watcher.close();
    });

    it("#translate() de claves anidadas", async () => {
        const i18n = new I18nLoader(true);
        await i18n.load("es");

        expect(await i18n.translate("nested.key", "es")).to.eq("value");
    });
});
