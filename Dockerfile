# Veriark SOC — production container. Pinned Node 22 LTS, reproducible install, NON-ROOT, binds 0.0.0.0.
# Connects to Postgres via VERIARK_SOC_DB / DATABASE_URL and to Raptor via RAPTOR_API_KEY.
# In prod: run `npm run migrate` as the DB OWNER once, then run this container with SOC_SKIP_MIGRATE=1
# connected as the non-bypassing app role (so Phase-5 RLS activates). See PRODUCTION.md.
FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY . .
RUN chown -R node:node /app
USER node
ENV HOST=0.0.0.0 PORT=8900 NODE_ENV=production
EXPOSE 8900
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8900)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["npm", "run", "serve"]
