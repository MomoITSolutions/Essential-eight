/* Minimal static server for Azure App Service (Linux, Node 22).
   App Service runs `npm start`; Oryx runs `npm run build` during deploy
   when SCM_DO_BUILD_DURING_DEPLOYMENT=true. */
const express = require("express");
const path = require("path");

const app = express();
const dist = path.join(__dirname, "dist");

app.use(express.static(dist));
app.get("*", (_req, res) => res.sendFile(path.join(dist, "index.html")));

const port = process.env.PORT || 8080;
app.listen(port, () => console.log(`Essential Eight Console listening on ${port}`));
