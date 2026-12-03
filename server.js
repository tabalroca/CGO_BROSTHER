const express = require('express');
const path = require('path');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const session = require('express-session');
require('dotenv').config();

const app = express();
const isProd = process.env.NODE_ENV === 'production';

if (isProd) {
    app.set('trust proxy', 1);
}

app.use(express.json());
app.use(cookieParser());
app.use(cors({
    origin: true,
    credentials: true
}));

app.use(express.static(path.join(__dirname)));

app.use(session({
    name: 'cgo.sid',
    secret: process.env.SESSION_SECRET || 'cgo_secreto_seguro_2026',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: isProd,
        maxAge: 1000 * 60 * 60 * 24
    }
}));

const db = mysql.createPool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT) || 3306,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
    enableKeepAlive: true,
    keepAliveInitialDelay: 0
});

db.getConnection((err, connection) => {
    if (err) {
        console.error('Error al conectar a MySQL:', err);
        return;
    }
    console.log('Servidor CGO conectado a MySQL.');
    connection.release();
});

function exigirSesion(req, res, next) {
    if (req.session && req.session.user) {
        return next();
    }
    return res.status(401).json({ success: false, message: 'Sesión no iniciada o expirada.' });
}

app.get('/api/auth/session', (req, res) => {
    if (req.session && req.session.user) {
        return res.json({ authenticated: true, user: req.session.user });
    }
    return res.json({ authenticated: false, user: null });
});

app.post('/api/auth/register', async (req, res) => {
    try {
        const { nombre, email, password } = req.body;

        if (!nombre || !nombre.trim() || !email || !password || password.length < 6) {
            return res.status(400).json({ success: false, message: 'Completa todos los campos (contraseña mínima de 6 caracteres).' });
        }

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email.trim())) {
            return res.status(400).json({ success: false, message: 'Formato de correo electrónico inválido.' });
        }

        const emailLimpio = email.trim().toLowerCase();

        db.query('SELECT id FROM usuarios WHERE email = ?', [emailLimpio], async (err, results) => {
            if (err) {
                console.error(err);
                return res.status(500).json({ success: false, message: 'Error interno del servidor.' });
            }

            if (results.length > 0) {
                return res.status(409).json({ success: false, message: 'El correo ya está registrado.' });
            }

            const hashedPassword = await bcrypt.hash(password, 10);
            const sql = 'INSERT INTO usuarios (nombre, email, password_hash, fecha_registro) VALUES (?, ?, ?, NOW())';

            db.query(sql, [nombre.trim(), emailLimpio, hashedPassword], (err, result) => {
                if (err) {
                    console.error(err);
                    return res.status(500).json({ success: false, message: 'Error al crear el usuario.' });
                }

                const usuarioCreado = { id: result.insertId, nombre: nombre.trim(), email: emailLimpio };
                req.session.user = usuarioCreado;

                const cookieOpts = {
                    maxAge: 1000 * 60 * 60 * 24,
                    sameSite: 'lax',
                    secure: isProd
                };

                res.cookie('cgo_sesion_activa', '1', cookieOpts);
                req.session.save((saveErr) => {
                    if (saveErr) {
                        console.error(saveErr);
                        return res.status(500).json({ success: false, message: 'Error al guardar la sesión.' });
                    }
                    res.status(201).json({ success: true, message: 'Cuenta creada con éxito.', user: usuarioCreado });
                });
            });
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ success: false, message: 'Error al procesar el registro.' });
    }
});

app.post('/api/auth/login', (req, res) => {
    const { email, password, recordar } = req.body;

    if (!email || !password) {
        return res.status(400).json({ success: false, message: 'Ingresa correo y contraseña.' });
    }

    const emailLimpio = email.trim().toLowerCase();

    db.query('SELECT id, nombre, email, password_hash FROM usuarios WHERE email = ?', [emailLimpio], async (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error en el servidor.' });
        }

        if (results.length === 0) {
            return res.status(401).json({ success: false, message: 'Credenciales incorrectas.' });
        }

        const user = results[0];
        const match = await bcrypt.compare(password, user.password_hash);

        if (!match) {
            return res.status(401).json({ success: false, message: 'Credenciales incorrectas.' });
        }

        const sesionUsuario = { id: user.id, nombre: user.nombre, email: user.email };
        req.session.user = sesionUsuario;

        const semanaMs = 1000 * 60 * 60 * 24 * 7;
        const sesionMs = 1000 * 60 * 60 * 24;
        const cookieOptsSemana = { maxAge: semanaMs, sameSite: 'lax', secure: isProd };
        const cookieOptsSesion = { maxAge: sesionMs, sameSite: 'lax', secure: isProd };

        if (recordar) {
            res.cookie('cgo_recordar_email', user.email, cookieOptsSemana);
            res.cookie('cgo_recordar_nombre', user.nombre, cookieOptsSemana);
        } else {
            res.clearCookie('cgo_recordar_email', { sameSite: 'lax', secure: isProd });
            res.clearCookie('cgo_recordar_nombre', { sameSite: 'lax', secure: isProd });
        }

        res.cookie('cgo_sesion_activa', '1', cookieOptsSesion);

        req.session.save((saveErr) => {
            if (saveErr) {
                console.error(saveErr);
                return res.status(500).json({ success: false, message: 'Error al guardar la sesión.' });
            }
            res.json({
                success: true,
                message: 'Inicio de sesión exitoso.',
                user: sesionUsuario
            });
        });
    });
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('cgo_sesion_activa', { sameSite: 'lax', secure: isProd });
    if (req.session) {
        req.session.destroy(() => {
            res.json({ success: true, message: 'Sesión cerrada.' });
        });
    } else {
        res.json({ success: true, message: 'Sesión cerrada.' });
    }
});

app.post('/api/reportes', exigirSesion, (req, res) => {
    const { tipoResiduo, calle, municipio, tipoLugar, lat, lng, referencia } = req.body;
    const solicitante = req.session.user.nombre;
    const latNum = Number(lat);
    const lngNum = Number(lng);

    if (
        !tipoResiduo ||
        !calle ||
        !calle.trim() ||
        !municipio ||
        !municipio.trim() ||
        Number.isNaN(latNum) ||
        Number.isNaN(lngNum) ||
        latNum < -90 ||
        latNum > 90 ||
        lngNum < -180 ||
        lngNum > 180
    ) {
        return res.status(400).json({ success: false, message: 'Datos incompletos o coordenadas inválidas.' });
    }

    const sql = `INSERT INTO reportes (solicitante, tipo_residuo, calle, municipio, tipo_lugar, latitud, longitud, referencia, fecha_creacion)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())`;

    db.query(
        sql,
        [solicitante, tipoResiduo.trim(), calle.trim(), municipio.trim(), (tipoLugar || 'Via publica').trim(), latNum, lngNum, (referencia || '').trim()],
        (err, result) => {
            if (err) {
                console.error(err);
                return res.status(500).json({ success: false, message: 'Error al guardar el reporte en MySQL.' });
            }
            res.status(201).json({ success: true, message: 'Reporte registrado exitosamente.', id: result.insertId });
        }
    );
});

app.get('/api/reportes', (req, res) => {
    db.query('SELECT * FROM reportes ORDER BY id DESC', (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error al consultar reportes.' });
        }
        res.json({ success: true, data: results });
    });
});

app.patch('/api/reportes/:id', exigirSesion, (req, res) => {
    const { id } = req.params;
    const { tipo_residuo, calle, municipio, referencia } = req.body;

    if (!tipo_residuo || !calle || !municipio) {
        return res.status(400).json({ success: false, message: 'Tipo de residuo, calle y municipio son obligatorios.' });
    }

    const sql = 'UPDATE reportes SET tipo_residuo = ?, calle = ?, municipio = ?, referencia = ? WHERE id = ?';
    db.query(sql, [tipo_residuo.trim(), calle.trim(), municipio.trim(), (referencia || '').trim(), id], (err, result) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error al actualizar el reporte.' });
        }
        if (result.affectedRows === 0) {
            return res.status(404).json({ success: false, message: 'Reporte no encontrado.' });
        }
        res.json({ success: true, message: 'Reporte actualizado.' });
    });
});

app.delete('/api/reportes/:id', exigirSesion, (req, res) => {
    const { id } = req.params;

    db.query('DELETE FROM reportes WHERE id = ?', [id], (err, result) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error al eliminar el reporte.' });
        }
        if (result.affectedRows === 0) {
            return res.status(404).json({ success: false, message: 'Reporte no encontrado.' });
        }
        res.json({ success: true, message: 'Reporte eliminado.' });
    });
});

app.post('/api/opiniones', exigirSesion, (req, res) => {
    const autor = req.session.user.nombre;
    const { puntuacion, mensaje } = req.body;
    const puntosNum = Number(puntuacion);

    if (!mensaje || !mensaje.trim() || !Number.isInteger(puntosNum) || puntosNum < 1 || puntosNum > 5) {
        return res.status(400).json({ success: false, message: 'Calificación (1 a 5) y comentario son obligatorios.' });
    }

    const sql = 'INSERT INTO opiniones (autor, puntuacion, mensaje, fecha_opinion) VALUES (?, ?, ?, NOW())';
    db.query(sql, [autor, puntosNum, mensaje.trim()], (err, result) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error al guardar la opinión.' });
        }
        res.status(201).json({ success: true, message: 'Opinión registrada.', id: result.insertId });
    });
});

app.get('/api/opiniones', (req, res) => {
    db.query('SELECT * FROM opiniones ORDER BY id DESC', (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ success: false, message: 'Error al obtener opiniones.' });
        }
        res.json({ success: true, data: results });
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Servidor CGO corriendo en http://localhost:${PORT}`);
});