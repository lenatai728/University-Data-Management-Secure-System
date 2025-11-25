# SETUP GUIDE

## 0. Go to /code
1. cd code

## 1. Set up virtual server + packages
0. IF venv is in the folder, please delete it first to re-setup
1. python3 -m venv venv
2. chmod u+x setup.sh
3. ./setup.sh

## 2a. RUN PERCONA SERVER (MYSQL DBMS) ON MACOS BY HOMEBREW
1. brew install percona-server 
2. brew services start percona-server

## 2b. RUN PERCONA SERVER (MYSQL DBMS) BY DOCKER
https://www.docker.com/products/docker-desktop/

## 3a. LOAD DATABASE 
3. mysql -u root < db_setup.sql
## 3b. LOAD SAMPLE DATA
4. mysql -u root < db_sample_data.sql

## 4. RUN FLASK 
5. source venv/bin/activate  # Enter virtual environment first!!! 
6. python3 app.py
7. Open http://127.0.0.1:5000

## NOTES
### START WEB SERVER EVERYTIME:
1. inside the virtual environment (venv):
source venv/bin/activate   
2. start flask program
python3 app.py
### START MYSQL ON PERCONA-SERVER:
mysql -u root
### Exit FLASK PROGRAM: 
CONTROL+C 
### EXIT MYSQL:
mysql> quit
### STOP PERCONA-SERVER:
brew services stop percona-server