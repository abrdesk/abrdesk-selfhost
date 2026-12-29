#!/usr/bin/env bun
// Makes the other self-host compose files from deploy/selfhost/compose.yml: the same services with
// another web server in front, each one complete, so a person downloads one file.
//   bun tools/selfhost-variants.js     (web/test/selfhost-compose.test.js says when it must run again)
const fs = require('fs');
const path = require('path');
const DIR = path.join(__dirname, '..', 'deploy', 'selfhost');

const LEAST = '    <<: *least\n';
const HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'Content-Security-Policy': "frame-ancestors 'self'" };

const indent = (t, n) => t.replace(/^(?=.)/gm, ' '.repeat(n));

const TRAEFIK_ROUTES = indent(`http:
  routers:
    abrdesk:
      rule: Host(\`\${ABRDESK_DOMAIN:?set ABRDESK_DOMAIN in .env}\`)
      entryPoints: [websecure]
      service: abrdesk
      middlewares: [headers]
      tls: {certResolver: letsencrypt}
  services:
    abrdesk:
      loadBalancer:
        servers: [{url: "http://gateway:3000"}]
  middlewares:
    headers:
      headers:
        stsSeconds: 31536000
        contentTypeNosniff: true
        referrerPolicy: same-origin
        # The gateway's own policy wins where it sends one; this is for the rest
        customResponseHeaders: {X-Frame-Options: SAMEORIGIN}
`, 8);
const nginxServer = (upstream) => `server {
  listen 443 ssl;
  http2 on;
  server_name \${ABRDESK_DOMAIN:?set ABRDESK_DOMAIN in .env};
  ssl_certificate /certs/fullchain.pem;
  ssl_certificate_key /certs/privkey.pem;
  client_max_body_size 10g;
  location / {
    proxy_pass http://${upstream};
    proxy_http_version 1.1;
    proxy_set_header Host $$host;
    # The address Nginx sees, never the one the client claims: the login limit counts by it
    proxy_set_header X-Forwarded-For $$remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    # Screens are WebSockets, open for hours
    proxy_set_header Upgrade $$http_upgrade;
    proxy_set_header Connection $$connection_upgrade;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_buffering off;
    proxy_request_buffering off;
    # Sent once, below
    proxy_hide_header X-Content-Type-Options;
  }
${Object.entries(HEADERS).map(([k, v]) => `  add_header ${k} "${v}" always;\n`).join('')}  add_header Strict-Transport-Security "max-age=31536000" always;
}
`;
const NGINX_CONF = indent(`worker_processes auto;
pid /run/nginx.pid;
events { worker_connections 4096; }
http {
  # The gateway's name is asked for again when its container is made new
  resolver 127.0.0.11 valid=10s;
  map $$http_upgrade $$connection_upgrade { default upgrade; '' close; }
  upstream abrdesk { zone abrdesk 64k; server gateway:3000 resolve; }
  server { listen 80 default_server; return 301 https://$$host$$request_uri; }
${indent(nginxServer('abrdesk'), 2)}}
`, 8);

const traefik = `  # Only a file tells Traefik where to go: it never gets the Docker socket
  traefik:
    image: traefik:v3.6.25
${LEAST}    cap_add: [NET_BIND_SERVICE]
    restart: unless-stopped
    mem_limit: 256m
    ports:
      - "80:80"
      - "443:443"
    tmpfs:
      - /run
    entrypoint: ["sh", "-c", 'printenv ROUTES > /run/abrdesk.yml && exec traefik "$$@"', "sh"]
    command:
      - --providers.file.filename=/run/abrdesk.yml
      - --entrypoints.web.address=:80
      - --entrypoints.web.http.redirections.entrypoint.to=websecure
      - --entrypoints.websecure.address=:443
      # A large upload takes longer than Traefik's 60 seconds
      - --entrypoints.websecure.transport.respondingtimeouts.readtimeout=0
      - --certificatesresolvers.letsencrypt.acme.tlschallenge=true
      - --certificatesresolvers.letsencrypt.acme.storage=/data/acme.json
      - --global.checknewversion=false
      - --global.sendanonymoususage=false
    environment:
      ROUTES: |
${TRAEFIK_ROUTES}    volumes:
      - traefik-data:/data
    depends_on:
      - gateway
    networks:
      - edge
`;
const nginx = `  # With your own certificate: ABRDESK_CERT_DIR holds fullchain.pem and privkey.pem. After a new
  # certificate: docker compose exec nginx nginx -s reload
  nginx:
    image: nginx:1.28-alpine
${LEAST}    cap_add: [NET_BIND_SERVICE, SETUID, SETGID, CHOWN]
    restart: unless-stopped
    mem_limit: 256m
    ports:
      - "80:80"
      - "443:443"
    tmpfs:
      - /var/cache/nginx
      - /run
    entrypoint: ["sh", "-c", "printenv NGINX_CONF > /run/nginx.conf && exec nginx -c /run/nginx.conf -g 'daemon off;'"]
    environment:
      NGINX_CONF: |
${NGINX_CONF}    volumes:
      - \${ABRDESK_CERT_DIR:?set ABRDESK_CERT_DIR in .env}:/certs:ro
    depends_on:
      - gateway
    networks:
      - edge
`;
const VARIANTS = {
    'compose.traefik.yml': {
        about: 'with Traefik and a certificate from Let\'s Encrypt', service: traefik, volumes: '  traefik-data:\n',
    },
    'compose.nginx.yml': {
        about: 'with Nginx and your own certificate', service: nginx, volumes: '',
    },
    'compose.own-proxy.yml': {
        about: 'behind your own web server on this machine. It sends https://<your domain> to\n# http://127.0.0.1:3000, with WebSockets, and replaces X-Forwarded-For (examples in README.md)',
        service: '', volumes: '',
        gateway: '    ports:\n      - "127.0.0.1:${ABRDESK_PORT:-3000}:3000"\n',
    },
    'compose.docker-proxy.yml': {
        about: 'behind your own web server in Docker, on its network (PROXY_NETWORK, "proxy" if not\n# set). Traefik reads the labels; any other one sends https://<your domain> to http://abrdesk-gateway:3000',
        service: '', volumes: '',
        gateway: `    labels:
      - traefik.enable=true
      - traefik.docker.network=\${PROXY_NETWORK:-proxy}
      - traefik.http.routers.abrdesk.rule=Host(\`\${ABRDESK_DOMAIN}\`)
      - traefik.http.routers.abrdesk.entrypoints=\${TRAEFIK_ENTRYPOINT:-websecure}
      - traefik.http.routers.abrdesk.tls=true
      - traefik.http.routers.abrdesk.middlewares=abrdesk-hsts
      - traefik.http.middlewares.abrdesk-hsts.headers.stsseconds=31536000
      - traefik.http.routers.abrdesk.tls.certresolver=\${TRAEFIK_CERTRESOLVER:-letsencrypt}
      - traefik.http.services.abrdesk.loadbalancer.server.port=3000
`,
        network: '      proxy:\n        aliases: [abrdesk-gateway]\n',
        networks: '  # Your web server\'s own network; it must exist\n  proxy:\n    name: ${PROXY_NETWORK:-proxy}\n    external: true\n',
    },
};

function make(base, v) {
    let s = base;
    const put = (re, text) => {
        if ((s.match(new RegExp(re.source, re.flags.replace('g', '') + 'g')) || []).length !== 1) throw new Error('compose.yml changed: not found once: ' + re);
        s = s.replace(re, () => text);
    };
    put(/^# This one brings [\s\S]*?selfhost-variants\.js\.\n/m, `# This one runs ${v.about}.\n# Made from compose.yml by tools/selfhost-variants.js: change it there.\n`);
    put(/^ {2}caddy:\n[\s\S]*?\n\n(?= {2}# Runs once)/m, v.service ? v.service + '\n' : '');
    put(/^ {2}caddy-data:\n {2}caddy-config:\n/m, v.volumes);
    if (v.gateway) put(/(?<= {2}gateway:\n(?: {4}.*\n)*?)(?= {4}environment:\n)/, v.gateway);
    if (v.network) {
        put(/(?<= {2}gateway:\n(?: {2,}.*\n)*?) {4}networks:\n {6}- edge\n {6}- internal\n/, '    networks:\n      edge:\n      internal:\n' + v.network);
        put(/(?<=^networks:\n)/m, v.networks);
    }
    // A real domain is needed here: the certificate, or the outer web server's route, is for it
    return s.replaceAll('${ABRDESK_DOMAIN:-localhost}', '${ABRDESK_DOMAIN:?set ABRDESK_DOMAIN in .env}');
}

const all = () => {
    const base = fs.readFileSync(path.join(DIR, 'compose.yml'), 'utf8');
    return Object.fromEntries(Object.entries(VARIANTS).map(([f, v]) => [f, make(base, v)]));
};
if (require.main === module) {
    for (const [f, text] of Object.entries(all())) fs.writeFileSync(path.join(DIR, f), text);
    // The files people download from the site (/install/, landing/server/docs.test.ts). The public copy has no landing/
    const site = path.join(DIR, '../../landing/public/install');
    if (fs.existsSync(site)) {
        for (const f of ['compose.yml', ...Object.keys(VARIANTS)]) fs.copyFileSync(path.join(DIR, f), path.join(site, f));
        fs.copyFileSync(path.join(DIR, '.env.example'), path.join(site, 'env.example'));
    }
}
module.exports = { all };
