import { expect } from "chai";
import knex from "knex";
import { KnexConnector, KnexFilterParser } from "../../src/db/index.js";

describe("KnexFilterParser", () => {
    it("#parseFiltersSimple()", async () => {
        let filters = {
            value: "test",
        };
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters))
            .toSQL();

        expect(query).not.to.be.null;
        expect(query).to.have.property("sql");
        expect(query).to.have.property("bindings");
        expect(query.bindings).to.deep.eq(["test"]);
    });
    it("#parseFiltersExact()", async () => {
        let filters = {
            value: {
                type: "exact",
                value: "test",
            },
        };
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters))
            .toSQL();

        expect(query).not.to.be.null;
        // expect(query).to.have.property('sql')
        // expect(query).to.have.property('bindings')
        // expect(query.bindings).to.deep.eq(['test'])
    });

    it("#parseFiltersBetween()", async () => {
        let filters = {
            value: {
                type: "between",
                start: "1",
                end: "10",
            },
        };
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters))
            .toSQL();

        console.log(query);
        expect(query).not.to.be.null;
        expect(query).to.have.property("sql");
        expect(query.sql).to.contains("between");
        expect(query).to.have.property("bindings");
        // expect(query.bindings).to.deep.eq(['1', '10'])
    });
    it("#parseFiltersIn()", async () => {
        let filters = {
            value: {
                type: "in",
                value: [1, 2, 3],
            },
        };
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters))
            .toSQL();

        console.log(query);
        expect(query).not.to.be.null;
        expect(query).to.have.property("sql");
        expect(query.sql).to.contains("in");
        expect(query).to.have.property("bindings");
        // expect(query.bindings).to.deep.eq([1, 2, 3])
    });

    it("#parseFiltersMultiple()", async () => {
        let filters = {
            value: {
                type: "in",
                value: [1, 2, 3],
            },
            value2: {
                type: "less",
                value: 3,
            },
            value3:{
                type: "any",
                value: "photos",
            }
        };
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters))
            .toSQL();

        console.log(query);
        expect(query).not.to.be.null;
        expect(query).to.have.property("sql");
        expect(query.sql).to.contains("in");
        expect(query.sql).to.contains("<");
        expect(query).to.have.property('bindings')
        expect(query.sql).to.contains("= ANY(value3)");
        expect(query.bindings).to.deep.eq([1, 2, 3, 3, 'photos'])
    });

    it("#parseSort()", async () => {
        let sort = {
            field: "test",
            direction: "ascend",
        };
        let sorts = KnexFilterParser.parseSort(sort);

        expect(sorts).not.to.be.null;
        expect(sorts).to.eq("test ASC");
    });

    it("#parseQueryString()", async () => {
        KnexConnector.setColumnAliases({
            test: {
                photos: "ANY(photos)",
            },
        });
        let string = "from:hi@retrace.io,foo@gmail.com to:me subject:vacations date:[1/10/2013 TO 15/04/2014] photos:beach";
        let query = knex("test")
            .from("test")
            .where((builder) => KnexFilterParser.parseQueryString(builder, string, "test"))
            .toSQL();
        console.log(query);

        expect(query).not.to.be.null;
        expect(query).to.have.property("sql");
    });
    const sql = (filters) =>
        knex({ client: "pg" })("test")
            .where((builder) => KnexFilterParser.parseFilters(builder, filters, "test"))
            .toSQL();

    it("#parseFilters rechaza nombres de columna con SQL", () => {
        for (const field of ["(1=1) OR (1=1", "name; drop table test", "a = a --", "id::text or true", "data->>'x' or 1"]) {
            let error;
            try {
                sql({ [field]: { type: "exact", value: "x" } });
            } catch (e) {
                error = e;
            }
            expect(error, field).to.exist;
            expect(error.status).to.eq(400);
        }
    });

    it("#parseFilters admite columnas, tabla.columna, rutas JSON y conversiones", () => {
        const query = sql({
            name: { type: "exact", value: "a" },
            "test.code": { type: "likeI", value: "b*" },
            "data->>'key'": { type: "exactraw", value: "c" },
            "data->'list'->0": { type: "notraw", value: "d" },
            "created_at::date": { type: "greaterEq", value: "2026-01-01" },
        });

        expect(query.sql).to.contains("data->>'key' = ?");
        expect(query.sql).to.contains("created_at::date >= ?");
        expect(query.bindings).to.deep.eq(["a", "b%", "c", "d", "2026-01-01"]);
    });

    it("#parseFilters con solo fecha final usa <=", () => {
        expect(sql({ created_at: { type: "date", end: "2026-01-01" } }).sql).to.contains('"created_at" <= ?');
        expect(sql({ created_at: { type: "betweenraw", end: "2026-01-01" } }).sql).to.contains("created_at <= ?");
    });

    it("#parseFilters inraw genera un parámetro por valor", () => {
        const query = sql({ code: { type: "inraw", value: "a,b" } });
        expect(query.sql).to.contains("code IN (?,?)");
        expect(query.bindings).to.deep.eq(["a", "b"]);
        expect(sql({ code: { type: "inraw", value: [] } }).sql).to.contains("1 = 0");
    });

    it("#parseFilters exists, null, listas y exactI", () => {
        expect(sql({ a: { type: "exists" }, b: { type: "notexists" } }).sql).to.contains('"a" is not null').and.contains('"b" is null');
        expect(sql({ a: null }).sql).to.contains('"a" is null');
        const list = sql({ a: [1, 2] });
        expect(list.sql).to.contains('"a" in (?, ?)');
        expect(list.bindings).to.deep.eq([1, 2]);
        expect(sql({ a: { type: "exactI", value: "X" } }).sql).to.contains("LOWER(a) = LOWER(?)");
    });

    it("#parseFilters rechaza tipos desconocidos", () => {
        let error;
        try {
            sql({ a: { type: "nope", value: 1 } });
        } catch (e) {
            error = e;
        }
        expect(error.status).to.eq(400);
    });

    it("#parseSort valida el campo y acepta asc/desc", () => {
        expect(KnexFilterParser.parseSort({ field: "test", direction: "desc" })).to.eq("test DESC");
        expect(KnexFilterParser.parseSort({ field: "test", direction: "descend" })).to.eq("test DESC");
        expect(KnexFilterParser.parseSort({ field: "test", direction: "asc" })).to.eq("test ASC");
        expect(() => KnexFilterParser.parseSort({ field: "(SELECT pg_sleep(5))", direction: "ascend" })).to.throw(/Invalid filter field/);
    });

    it("#parseQueryString responde 400 a claves FQL no válidas", () => {
        for (const value of ["name;drop:foo", "name):x", 123]) {
            let error;
            try {
                sql({ q: { type: "fql", value } });
            } catch (e) {
                error = e;
            }
            expect(error, String(value)).to.exist;
            expect(error.status).to.eq(400);
        }
        expect(sql({ q: { type: "fql", value: "name:foo" } }).bindings).to.deep.eq(["foo"]);
    });
});
