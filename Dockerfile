# Veriark SOC — production container. Node LTS, prod deps only, binds 0.0.0.0 via HOST.
# Connects to Postgres via VERIARK_SOC_DB / DATABASE_URL and to Raptor via RAPTOR_API_KEY.
# In prod: run `npm run migrate` as the DB OWNER once, then run this container with SOC_SKIP_MIGRATE=1
# connected as the non-bypassing app role (so Phase-5 RLS activates). See PRODUCTION.md.
FROM node:lts-slim
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund
COPY . .
ENV HOST=0.0.0.0 PORT=8900 NODE_ENV=production
EXPOSE 8900
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8900)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["npm", "run", "serve"]
