import sqlite3

DATABASE = 'data.db'

# Connect to the database
conn = sqlite3.connect(DATABASE)
cursor = conn.cursor()

# Drop existing 'users' table (only if resetting)
cursor.execute("DROP TABLE IF EXISTS users")

# Create the updated 'users' table with 'dob' and 'favorite_name'
cursor.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        hash TEXT NOT NULL,
        safecode TEXT NOT NULL,
        dob TEXT,  -- Allowing NULL initially, will be updated in registerform
        favorite_name TEXT
    )
''')

# Commit changes and close connection
conn.commit()
conn.close()

print("Database and users table updated successfully.")
