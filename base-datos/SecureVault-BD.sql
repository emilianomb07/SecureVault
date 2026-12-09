DROP DATABASE IF EXISTS securevault_db;
CREATE DATABASE securevault_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE securevault_db;

CREATE TABLE roles (
    id_rol INT AUTO_INCREMENT PRIMARY KEY,
    nombre_rol VARCHAR(30) NOT NULL UNIQUE,
    descripcion VARCHAR(150) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE usuarios (
    id_usuario INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(80) NOT NULL,
    apellido_paterno VARCHAR(60) NOT NULL,
    apellido_materno VARCHAR(60) NULL,
    username VARCHAR(50) NOT NULL UNIQUE,
    password_hash CHAR(64) NOT NULL,
    password_salt CHAR(32) NOT NULL,
    correo VARCHAR(120) NOT NULL UNIQUE,
    id_rol INT NOT NULL,
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_usuarios_rol FOREIGN KEY (id_rol) REFERENCES roles(id_rol)
) ENGINE=InnoDB;

CREATE TABLE ordenes (
    id_orden INT AUTO_INCREMENT PRIMARY KEY,
    id_solicitante INT NOT NULL,
    monto_cifrado VARCHAR(255) NOT NULL,
    beneficiario_cifrado VARCHAR(512) NOT NULL,
    descripcion VARCHAR(500) NOT NULL,
    fecha_registro BIGINT NOT NULL,
    firma_solicitante VARCHAR(512) NOT NULL,
    estado ENUM('PENDIENTE', 'AUTORIZADA', 'RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
    id_autorizador INT NULL,
    fecha_resolucion BIGINT NULL,
    firma_autorizador VARCHAR(512) NULL,
    CONSTRAINT fk_ordenes_solicitante FOREIGN KEY (id_solicitante) REFERENCES usuarios(id_usuario),
    CONSTRAINT fk_ordenes_autorizador FOREIGN KEY (id_autorizador) REFERENCES usuarios(id_usuario),
    CONSTRAINT chk_segregacion_funciones CHECK (id_autorizador IS NULL OR id_autorizador <> id_solicitante),
    INDEX idx_ordenes_estado (estado)
) ENGINE=InnoDB;

CREATE TABLE documentos (
    id_documento INT AUTO_INCREMENT PRIMARY KEY,
    id_orden INT NOT NULL,
    nombre VARCHAR(255) NOT NULL,
    tipo VARCHAR(50) NOT NULL,
    tamano INT NOT NULL,
    contenido MEDIUMBLOB NOT NULL,
    CONSTRAINT fk_documentos_orden FOREIGN KEY (id_orden) REFERENCES ordenes(id_orden),
    CONSTRAINT chk_documentos_tamano CHECK (tamano > 0 AND tamano <= 2097152)
) ENGINE=InnoDB;

CREATE TABLE codigos_verificacion (
    id_codigo INT AUTO_INCREMENT PRIMARY KEY,
    id_usuario INT NOT NULL,
    proposito ENUM('LOGIN', 'RESOLUCION') NOT NULL,
    id_orden INT NULL,
    decision ENUM('AUTORIZAR', 'RECHAZAR') NULL,
    codigo_hash CHAR(64) NOT NULL,
    codigo_salt CHAR(32) NOT NULL,
    fecha_expiracion BIGINT NOT NULL,
    intentos INT NOT NULL DEFAULT 0,
    usado TINYINT(1) NOT NULL DEFAULT 0,
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_codigos_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios(id_usuario),
    CONSTRAINT fk_codigos_orden FOREIGN KEY (id_orden) REFERENCES ordenes(id_orden),
    CONSTRAINT chk_codigos_proposito CHECK (
        (proposito = 'LOGIN' AND id_orden IS NULL AND decision IS NULL)
        OR (proposito = 'RESOLUCION' AND id_orden IS NOT NULL AND decision IS NOT NULL)
    ),
    INDEX idx_codigos_usuario (id_usuario, proposito, usado)
) ENGINE=InnoDB;

CREATE TABLE tokens_revocados (
    id_revocacion INT AUTO_INCREMENT PRIMARY KEY,
    jti VARCHAR(64) NOT NULL UNIQUE,
    id_usuario INT NOT NULL,
    fecha_revocacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_expiracion BIGINT NOT NULL,
    CONSTRAINT fk_tokens_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios(id_usuario)
) ENGINE=InnoDB;

CREATE TABLE bitacora_seguridad (
    id_evento BIGINT AUTO_INCREMENT PRIMARY KEY,
    fecha_evento VARCHAR(30) NOT NULL,
    id_usuario INT NULL,
    username_actor VARCHAR(50) NOT NULL,
    accion VARCHAR(60) NOT NULL,
    recurso VARCHAR(80) NOT NULL,
    resultado VARCHAR(30) NOT NULL,
    detalle VARCHAR(500) NOT NULL,
    hash_anterior CHAR(64) NOT NULL,
    hash_actual CHAR(64) NOT NULL,
    CONSTRAINT fk_bitacora_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios(id_usuario)
) ENGINE=InnoDB;

INSERT INTO roles (nombre_rol, descripcion) VALUES
  ('OPERADOR',    'Registra y firma ordenes; no puede autorizar sus propias ordenes'),
  ('AUTORIZADOR', 'Revisa ordenes, verifica la firma del solicitante y autoriza o rechaza con MFA y firma digital'),
  ('AUDITOR',     'Consulta la bitacora y ejecuta la auditoria de integridad');

INSERT INTO usuarios (nombre, apellido_paterno, apellido_materno, username, password_hash, password_salt, correo, id_rol) VALUES
  ('Lenin Jesus', 'Hernandez', 'Ramirez',  'operador01',    'd7639bbc634d3d1df3ac7ebf73373bf5699e7d71151665f450fc271ba42a415c', '7f516be81b029e3bfa36b3b3d9a191eb', 'leninjhernandezr@gmail.com',              1),
  ('Emiliano',    'Morales',   'Baizabal', 'autorizador01', 'adef17fc60b5f0b2c93c76c766d264ba687dc8ae35b46595e5712f8e9bb66568', '3b27344d41fdb38afacf83100aa787b2', 'moralesbaiza1@gmail.com',                 2),
  ('Segundo',     'Autorizador', NULL,     'autorizador02', '0743b3b54a48bdbdbd15dffcbe90d3602d950046396ad571dc4c0194d191f563', '4142ae55d40b6921d90c44293dc020cd', 'leninjhernandezr+autorizador2@gmail.com', 2),
  ('Oficial',     'Seguridad', 'Auditor',  'auditor01',     '7f11010a0b177d31872ce3410edc2f00ca76a1159d8270fdf9ba87555ebf75db', '15c74f6b58b5c5bfba88714fddef1b69', 'leninjhernandezr+auditor@gmail.com',      3);

DROP USER IF EXISTS 'sv_core_app'@'localhost';
CREATE USER 'sv_core_app'@'localhost' IDENTIFIED BY 'SvCore_2026#MenorPriv';

GRANT SELECT                 ON securevault_db.roles                TO 'sv_core_app'@'localhost';
GRANT SELECT                 ON securevault_db.usuarios             TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault_db.ordenes              TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT         ON securevault_db.documentos           TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault_db.codigos_verificacion TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT         ON securevault_db.tokens_revocados     TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT         ON securevault_db.bitacora_seguridad   TO 'sv_core_app'@'localhost';
