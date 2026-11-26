@echo off
cd /d "%~dp0"
if not exist "node_modules" (
  echo Installing dependencies...
  call npm install
)
if not exist "dist\examples\visual-demo-ui\server.js" (
  echo Building TFrenzy Shield Core...
  call npm run build
)
echo Starting TFrenzy Shield Desktop App...
node dist\examples\visual-demo-ui\server.js
pause

