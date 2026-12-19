const path = require("node:path");

const projectRoot = path.resolve(__dirname);

module.exports = {
  apps: [
    {
      name: "ad-api",
      cwd: projectRoot,
      script: "dist-server/server/src/index.js",
      node_args: "--env-file=.env",
      instances: 1,
      exec_mode: "fork",
      autorestart: true,
      watch: false,
      max_memory_restart: "512M",
      env: {
        NODE_ENV: "production",
        HOST: "127.0.0.1",
        PORT: 5009,
      },
    },
  ],
};
