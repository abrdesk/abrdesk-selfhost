# abrdesk on Kubernetes

The Helm chart of self-hosted abrdesk. Each computer is a pod with its own disk, in a namespace made
for its owner. For one server without Kubernetes, the [compose file](../../selfhost/README.md) is simpler.

Status: on 2026-12-28 it was installed on three empty clusters, all with Cilium 1.20 and Traefik, and a computer was
opened in a browser on each: k3s 1.36, k3s 1.37, and Kubernetes 1.35 made by kubeadm (kind, two nodes). On k3s 1.36 also: a
file up and down, stop, start, delete, an upgrade, and what a computer can and cannot reach; on 1.37 also: a file up, and
a computer with a new image. Not yet checked: managed clusters, other ingress controllers, a real domain with its
certificate, OIDC through the chart.

## What you need

- Helm 3.14 or newer.
- Kubernetes 1.30 or newer, x86-64 nodes, cluster domain `cluster.local`, and the DNS service
  `kube-dns` in `kube-system` (the usual name, CoreDNS too).
- **Cilium** as the cluster's network. Its policies keep the computers away from your cluster, and
  those of different people away from each other (the computers of one person can reach each other). The chart refuses to install without it.
- A default StorageClass, for the disks of the computers.
- An ingress controller that passes WebSockets, and a certificate for your domain.
- About 5.5 GB on each node for the desktop image, and free memory for each computer: 4, 8 or 16 GB is
  reserved, by its size.
- One abrdesk per cluster: the names of its roles are for the whole cluster.
- The computers' desktop container has `SYS_ADMIN` and no seccomp filter (Chrome's own sandbox needs
  it). Their namespaces need the Pod Security level `privileged`. A container shares the node's kernel:
  do not give a computer to someone you would not let run a program on the node.

## Install

```sh
helm install abrdesk oci://ghcr.io/abrdesk/charts/abrdesk --version 1.82.0 \
  -n abrdesk --create-namespace \
  --set domain=cloud.example.com \
  --set ingress.tlsSecretName=abrdesk-tls \
  --set ingress.controllerNamespace=traefik
```

`ingress.controllerNamespace` is where your ingress controller runs (`kube-system` on k3s). Leave it out when the controller runs on the node's own network (`hostNetwork`):
with it nobody would get in. If your cluster's API server listens on another port than 443 or 6443
(MicroK8s: 16443), add `--set 'apiServerPorts={443,16443}'`.

It prints the command that shows the admin's password. With cert-manager, add:

```sh
  --set-string 'ingress.annotations.cert-manager\.io/cluster-issuer=letsencrypt'
```

All settings are in [values.yaml](values.yaml).

## The ingress controller

- It must replace `X-Forwarded-For` with the address it sees, or add to its end. Traefik and
  ingress-nginx do. The sign-in limit counts by that address.
- Only pods of `ingress.controllerNamespace` reach the gateway. Without it, any pod of the cluster except
  the computers can write an address of its choice in that header and get around the limit per address
  (the limit per account stays).
- If the controller sees one address for everybody (a load balancer that hides the client's; k3s's
  own does, too, without this setting), five wrong passwords from anyone stop the sign-in for all for 15 minutes. Set
  `externalTrafficPolicy: Local` on the controller's Service, where your load balancer supports it.
- With Traefik only HTTPS is answered (the annotation in `values.yaml`). With another one, turn on its
  redirect to HTTPS.
- Traefik ends an upload after 60 seconds: set
  `transport.respondingTimeouts.readTimeout` of its `websecure` entry point to 0. ingress-nginx refuses
  uploads over 1 MB: add the annotations `nginx.ingress.kubernetes.io/proxy-body-size: 10g`,
  `proxy-request-buffering: "off"` and `proxy-read-timeout: "3600"` (same prefix).

## Many people: sign-in with your identity provider

Set `oidc.enabled=true`, `oidc.issuer`, `oidc.clientId`, `oidc.clientSecret` and `oidc.adminEmails`. The
provider's redirect address is `https://<domain>/login/callback`. What it means and how to end a
person's access: [the Docker guide](../../selfhost/README.md#many-people-sign-in-with-your-identity-provider)
(`kubectl -n abrdesk exec deploy/gateway -- bun bin/revoke-user.js ...`).

## Update

`helm upgrade abrdesk oci://ghcr.io/abrdesk/charts/abrdesk --version <new> -n abrdesk --reset-then-reuse-values`

The secrets, the password and the data stay. The gateway is away for some seconds, and open screens
connect again. A computer takes the new image at its next stop and start.

## Your own secrets, and Argo CD

The chart makes its secrets once and reads them back from the cluster. A tool that only renders the
chart cannot do that and would make new ones each time: make a Secret yourself and name it in
`existingSecret` (the keys are in `values.yaml`). After a change in it:
`kubectl -n abrdesk rollout restart deploy/gateway deploy/orchestrator`.

## Remove

`helm uninstall abrdesk -n abrdesk` leaves the computers running, with their policies, and keeps the
disk `gateway-data` and the Secret `abrdesk`: a new install with the same name in the same namespace
goes on from there. To delete everything, **with all files**:

```sh
helm uninstall abrdesk -n abrdesk
kubectl delete namespace -l udesk.managed=orchestrator
kubectl delete namespace abrdesk
```
