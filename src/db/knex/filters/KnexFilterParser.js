import { Utils } from "../../../common/index.js";

import { FQLParser, KnexParser } from "@landra_sistemas/fql-parser";
import KnexConnector from "../KnexConnector.js";

// Columna (o tabla.columna) con ruta JSON (->, ->>) y conversión (::tipo) opcionales. Sin espacios ni operadores:
// es lo único que puede llegar del cliente a un whereRaw/orderByRaw sin escapar.
const SAFE_FIELD = /^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*(->>?('\w+'|\d+))*(::[A-Za-z_]\w*(\[\])?)?$/;

function badRequest(message) {
    return Object.assign(new Error(message), { status: 400 });
}

function safeField(field) {
    if (typeof field !== "string" || !SAFE_FIELD.test(field)) {
        throw badRequest(`Invalid filter field: ${String(field).slice(0, 100)}`);
    }
    return field;
}

export default class KnexFilterParser {
    /**
     *
     * @param {*} builder
     * @param {*} string
     * @returns
     */
    static parseQueryString(builder, string, tableName) {
        const options = {
            allowGlobalSearch: true,
            caseInsensitive: true,
        };
        //Agregar los aliases en caso de que se hayan configurado de forma global
        if (KnexConnector.columnAliases && KnexConnector.columnAliases[tableName]) {
            options.aliases = KnexConnector.columnAliases[tableName];
        }
        //Options
        if (KnexConnector.caseInsensitive !== undefined) {
            options.caseInsensitive = KnexConnector.caseInsensitive;
        }
        if (KnexConnector.allowGlobalSearch !== undefined) {
            options.allowGlobalSearch = KnexConnector.allowGlobalSearch;
        }
        const parser = new FQLParser(options);
        let data;
        try {
            data = parser.parse(string);
        } catch (e) {
            // La consulta la escribe el usuario (claves no válidas, sintaxis, límites): es un 400, no un 500
            throw Object.assign(e, { status: 400 });
        }

        return new KnexParser(tableName).toKnex(builder, data);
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

            if (elm === null) {
                query = query.whereNull(prop);
            } else if (Array.isArray(elm)) {
                query = query.whereIn(prop, elm);
            } else if (typeof elm === "object") {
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
                            query = query.where(prop, "<=", elm.end);
                        }
                        break;
                    case "dateraw":
                    case "betweenraw":
                        if (elm.start && elm.end) {
                            query = query.whereRaw(`${safeField(prop)} BETWEEN ? AND ?`, [elm.start, elm.end]);
                        }
                        if (elm.start && !elm.end) {
                            query = query.whereRaw(`${safeField(prop)} >= ?`, [elm.start]);
                        }
                        if (!elm.start && elm.end) {
                            query = query.whereRaw(`${safeField(prop)} <= ?`, [elm.end]);
                        }
                        break;
                    case "jsonb":
                        query = query.whereRaw(`${safeField(prop)} ILIKE ?`, ["%" + elm.value + "%"]);
                        break;
                    case "full-text-psql":
                        query = query.whereRaw(`to_tsvector(${safeField(prop)}::text) @@ to_tsquery(?)`, [elm.value]);
                        break;

                    case "greater":
                    case "greaterraw":
                        query = query.whereRaw(`${safeField(prop)} > ?`, [elm.value]);
                        break;
                    case "greaterEq":
                    case "greaterEqraw":
                        query = query.whereRaw(`${safeField(prop)} >= ?`, [elm.value]);
                        break;
                    case "less":
                    case "lessraw":
                        query = query.whereRaw(`${safeField(prop)} < ?`, [elm.value]);
                        break;
                    case "lessEq":
                    case "lessEqraw":
                        query = query.whereRaw(`${safeField(prop)} <= ?`, [elm.value]);
                        break;
                    case "exists":
                        query = query.whereNotNull(prop);
                        break;
                    case "notexists":
                        query = query.whereNull(prop);
                        break;
                    case "exact":
                    case "exactraw":
                        query = query.whereRaw(`${safeField(prop)} = ?`, [elm.value]);
                        break;
                    case "exactI":
                        query = query.whereRaw(`LOWER(${safeField(prop)}) = LOWER(?)`, [elm.value]);
                        break;
                    case "in": {
                        const columns = prop.includes(",") ? prop.split(",") : prop;
                        if (!Array.isArray(elm.value) && elm.value != undefined) {
                            query = query.whereIn(columns, elm.value.split(","));
                        } else if (elm.value != undefined) {
                            query = query.whereIn(columns, elm.value);
                        }
                        break;
                    }
                    case "inraw": {
                        if (elm.value != undefined) {
                            const values = Array.isArray(elm.value) ? elm.value : elm.value.split(",");
                            if (values.length === 0) {
                                query = query.whereRaw("1 = 0");
                            } else {
                                query = query.whereRaw(`${safeField(prop)} IN (${values.map(() => "?").join(",")})`, values);
                            }
                        }
                        break;
                    }
                    case "not":
                    case "notraw":
                        query = query.whereRaw(`${safeField(prop)} != ?`, [elm.value]);
                        break;
                    case "like":
                    case "likeraw":
                        query = query.whereRaw(` ${safeField(prop)} LIKE ?`, [Utils.replaceAll(elm.value, "*", "%")]);
                        break;
                    case "notlike":
                    case "notlikeraw":
                        query = query.whereRaw(` ${safeField(prop)} NOT LIKE ?`, [Utils.replaceAll(elm.value, "*", "%")]);
                        break;
                    case "likeI":
                        query = query.whereRaw(` ${safeField(prop)} ILIKE ?`, [Utils.replaceAll(elm.value, "*", "%")]);
                        break;
                    case "notlikeI":
                        query = query.whereRaw(` ${safeField(prop)} NOT ILIKE ?`, [Utils.replaceAll(elm.value, "*", "%")]);
                        break;
                    case "null":
                    case "nullraw":
                        query = query.whereRaw(`${safeField(prop)} is NULL`);
                        break;
                    case "notnull":
                    case "notnullraw":
                        query = query.whereRaw(`${safeField(prop)} is not NULL`);
                        break;
                    case "any":
                        query = query.whereRaw(`? = ANY(${safeField(prop)})`, [elm.value]);
                        break;
                    default:
                        // Ignorarlo devolvería todas las filas, aunque el filtro fuera de permisos
                        throw badRequest(`Unknown filter type: ${String(elm.type).slice(0, 50)}`);
                }
            } else {
                //Si el valor no es un objeto se devuelve
                query = query.where(prop, elm);
            }
        }

        return query;
    }

    /**
     * Conversion de un objeto {field: XX, direction: ascend|descend|asc|desc} a un ORDER BY
     *
     * @param {*} sorts
     */
    static parseSort(sort) {
        if (!sort.field || !sort.direction) {
            return 1;
        }

        let direction = "ASC";
        if (sort.direction === "descend" || String(sort.direction).toLowerCase() === "desc") {
            direction = "DESC";
        }

        return safeField(sort.field) + " " + direction;
    }
}
