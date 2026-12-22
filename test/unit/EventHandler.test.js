import { expect } from "chai";
import cluster from "cluster";
import { EventHandler, App } from "../../src/index.js";

describe("EventHandler", () => {
    it("#simple()", async () => {
        let events = new EventHandler();

        var testString;

        events.on("test", function test({ str }) {
            testString = str;
        });

        events.emit("test", { str: "asdf" });
        expect(testString).not.to.be.undefined;
        expect(testString).to.eq("asdf");
    });

    //TODO review clustered event usecases
    // it('#clustered()', async () => {

    //     cluster.isMaster = true;
    //     cluster.isWorker = false;

    //     process.env.CLUSTERED = true;

    //     await App.init();
    //     App.server.start();

    //     var testString;

    //     App.events.on('test', function test({ str }, callback) {
    //         testString = str;
    //         console.log(str)

    //         expect(callback).to.be.a("function");
    //         callback('calling back')
    //     });

    //     try {
    //         App.events.emit('test', { str: 'asdf' }, (data) => { console.log(data + "-wii") })
    //     } catch (ex) {

    //     }
    //     // await Utils.sleep(3000);

    //     expect(testString).not.to.be.undefined;
    //     expect(testString).to.eq('asdf');
    // });

    // it('#clusterWorker()', async () => {

    //     cluster.isMaster = false;
    //     cluster.isWorker = true;

    //     await App.init();
    //     App.server.start();
    //     let events = new EventHandler();

    //     var testString;

    //     events.on('test', function test({ str, owner }) {
    //         testString = str;
    //         console.log(str)
    //         console.log("owner: " + owner)
    //     });

    //     try {
    //         events.emit('test', { str: 'asdf' })
    //     } catch (ex) {

    //     }
    //     // await Utils.sleep(3000);

    //     expect(testString).not.to.be.undefined;
    //     expect(testString).to.eq('asdf');
    // });
    it("#emit() devuelve si había escuchadores", () => {
        const events = new EventHandler();
        events.on("with", () => {});

        expect(events.emit("with", {})).to.eq(true);
        expect(events.emit("without", {})).to.eq(false);
    });
});
