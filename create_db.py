import sqlite3
from werkzeug.security import generate_password_hash

# Conexión a la base de datos (se creará automáticamente si no existe)
conn = sqlite3.connect('example.db')

# Crear un cursor
c = conn.cursor()

# Eliminar la tabla de usuarios si ya fue creada
c.execute('DROP TABLE IF EXISTS users')
# Crear la tabla de usuarios
c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
''')

# Función para hash de contraseñas


def hash_password(password):
    return generate_password_hash(password)

# Insertar un usuario de prueba (las contraseñas están en SHA256 de 'password')
c.execute('''
    INSERT INTO users (username, password, role) VALUES
    ('admin', ?, 'admin'),
    ('user', ?, 'user')
''', (hash_password('password'), hash_password('password')))

# Eliminar la tabla de comentarios si ya fue creada
c.execute('DROP TABLE IF EXISTS comments')
# Crear la tabla de comentarios
c.execute('''
    CREATE TABLE comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )
''')

# Guardar los cambios y cerrar la conexión
conn.commit()
conn.close()

print("Base de datos y tablas creadas con éxito.")
