@echo off
cd /d "%~dp0issuer-cli"
if not exist "node_modules" (
  echo Installing Vendor Studio dependencies...
  call npm install
)
if not exist "dist\src\desktop-app.js" (
  echo Building Vendor Studio...
  call npm run build
)
echo Launching TFrenzy Vendor Desktop Studio...
node dist\src\desktop-app.js
pause
