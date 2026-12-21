import os
import mysql.connector

def get_connected():
    return mysql.connector.connect(
        host = "localhost",
        username = "root",
        password = "",
        db = "authentication"
    )