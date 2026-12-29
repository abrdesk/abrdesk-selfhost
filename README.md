# abrdesk

abrdesk is a cloud desktop: a Linux computer that runs on your server and that you open in your
browser. You get a panel to create, start, stop and delete computers.

## Start

You need a Linux server with Docker, and a domain name that points at it. There is nothing to clone or
build: download [compose.yml](deploy/selfhost/compose.yml) into an empty folder, and there:

```sh
echo 'ABRDESK_DOMAIN=cloud.example.com' > .env
docker compose up -d
docker compose logs setup     # your address, e-mail and password
```

The images download at the first start. Without a domain it runs at `https://localhost`. The full guide
(Traefik, Nginx or your own web server in place of Caddy, sign-in for many people, backup, update,
security notes): [deploy/selfhost/README.md](deploy/selfhost/README.md).

On Kubernetes: [the Helm chart](deploy/helm/abrdesk/README.md).

## The desktop of the server itself

To see a Linux server's own desktop in your browser, without Docker and without a panel:
[vps-desktop/](vps-desktop/README.md), or the guide at https://abrdesk.com/docs/server-desktop/.

## License

abrdesk is licensed under the Business Source License 1.1 (see [LICENSE](LICENSE)).

- You may use it, copy it and change it for personal, non-commercial use on your own servers.
- You may not offer it to others as a paid or hosted service without a commercial license.
- Four years after the first public release of each version, that version becomes
  available under the Apache License, Version 2.0.
