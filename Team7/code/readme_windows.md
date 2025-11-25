# Windows Setup Guide

## 0a. Make sure your project contains the following folders/files:
```
/code
    .env
    app.py
    crypto_utils.py
    input_validator.py
    setup.sh
    requirements.txt
    flask.log
    db_setup.sql
    db_sample_data.sql
    readme_macOS.md
    readme_windows.md
```

## 0b. Go to /code:
cd code

## 1. Setup environment + packages in CMD
rmdir /s /q venv   # remove old venv if exists
python -m venv venv   # Create new virtual environment
venv\Scripts\activate.bat   # Activate virtual environment
pip install -r requirements.txt  # Install packages

## 2a RUN PERCONA SERVER (MYSQL DBMS) BY DOCKER in CMD
Download from: https://www.docker.com/products/docker-desktop/
Install Docker Desktop for Windows
Start Docker Desktop
Run Percona Server in Docker:
### Pull Percona Server image
```
docker pull percona/percona-server:8.0  
```
### Run Percona Server container
```
docker run -d --name percona-server -p 3306:3306 -e MYSQL_ROOT_PASSWORD=rootpassword percona/percona-server:8.0
```
### Verify it's running
```
docker ps                               
```
## 2b. Access MySQL in Docker (Optional)
docker exec -it percona-server mysql -u root -p             # > Enter password: rootpassword

## 3a. Load Database
docker cp db_setup.sql percona-server:/tmp/                                    # Copy SQL file to container
docker exec -i percona-server mysql -u root -prootpassword < db_setup.sql      # Execute SQL file

## 3b. Load Sample Data
docker cp db_sample_data.sql percona-server:/tmp/
docker exec -i percona-server mysql -u root -prootpassword < db_sample_data.sql

## 4a. Run Flask Application in CMD:
venv\Scripts\activate.bat           # Make sure activated virtual environment
python app.py                       # Run Flask app

## 4b. Open browser and go to
http://127.0.0.1:5000


## Notes:
### Exit Flask
Ctrl + C
### Exit MySQL shell
mysql> quit
### Stop percona-server
docker stop percona-server          # Stop container
docker stop percona-server          # Stop and remove container
### Remove percona-server
docker rm percona-server            # docker rm percona-server

