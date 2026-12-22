process.env.PORT=3884
process.env.DISABLE_LOGGER = true
process.env.REPL_ENABLED = false

process.env.DEFAULT_LANG = "es"
// CRYPT_IV solo hace falta para los tests de compatibilidad con los valores anteriores a la 0.4
process.env.CRYPT_IV = "f4369252e47d002915c5304abc448446"
process.env.CRYPT_SECRET = "76a6b3da38c6f86b1ebf490499c4b1e151f9e767ae65c770c7b583878fccc885"
process.env.JWT_SECRET = "you shall not pass"
process.env.JWT_ALGORITHM = "HS256"
process.env.JWT_EXPIRES = "2 days"
process.env.JWT_AUDIENCE="MyAudience"
process.env.JWT_ISSUER="Landra Sistemas"
process.env.JWT_SUBJECT="MySub"


process.env.DEBUG_EVENTS = false