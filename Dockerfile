# Veriark SOC — production container. Node 24 LTS (OpenSSL 3.5), reproducible install, NON-ROOT, binds 0.0.0.0.
# Node >= 24.6 + OpenSSL >= 3.5 is REQUIRED for E3 post-quantum evidence signing (native ML-DSA-65 /
# FIPS 204 via node:crypto). Node 22 shipped OpenSSL 3.0 which lacks ML-DSA — do NOT downgrade the base
# below 24 or the evidence signer degrades to classical-only. Postgres via VERIARK_SOC_DB / DATABASE_URL;
# Raptor via RAPTOR_API_KEY. In prod run migrations as DB OWNER once, then run with SOC_SKIP_MIGRATE=1
# connected as the non-bypassing app role (so RLS activates). See PRODUCTION.md.
FROM node:24-slim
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
