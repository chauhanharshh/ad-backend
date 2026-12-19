module.exports = {
  apps: [
    {
      name: "ad-api",
      script: "backend/dist-server/server/src/index.js",
      node_args: "--env-file=backend/.env",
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
