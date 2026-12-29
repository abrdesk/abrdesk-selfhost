{{- define "abrdesk.image" -}}
{{ .root.Values.images.registry }}/abrdesk-{{ .name }}:{{ .root.Values.images.tag | default .root.Chart.AppVersion }}
{{- end }}
{{- define "abrdesk.secret" -}}
{{ .Values.existingSecret | default "abrdesk" }}
{{- end }}
{{/* Every container: no root, no rights, nothing written outside its volumes */}}
{{- define "abrdesk.least" -}}
securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
{{- end }}
{{- define "abrdesk.pod" -}}
enableServiceLinks: false
securityContext: {runAsNonRoot: true, runAsUser: {{ . }}, runAsGroup: {{ . }}, fsGroup: {{ . }}, fsGroupChangePolicy: OnRootMismatch, seccompProfile: {type: RuntimeDefault}}
{{- end }}
{{- define "abrdesk.dns" -}}
- toEndpoints: [{matchLabels: {k8s:io.kubernetes.pod.namespace: kube-system, k8s-app: kube-dns}}]
  toPorts: [{ports: [{port: "53", protocol: ANY}]}]
{{- end }}
{{/* Changes when a setting does, so the pods start again. The secret ones count only mixed with a long
random value from the cluster: a bare hash of a password could be guessed by whoever reads a Deployment */}}
{{- define "abrdesk.settings" -}}
{{- $v := deepCopy .Values }}
{{- $_ := set $v.admin "password" "" }}
{{- $_ := set $v.oidc "clientSecret" "" }}
{{- $data := (lookup "v1" "Secret" .Release.Namespace (include "abrdesk.secret" .)).data | default dict }}
{{- $salt := get $data "SESSION_SECRET" }}
{{- $secret := "" }}
{{- if $salt }}{{ $secret = printf "%s %s %s %s" $salt .Values.admin.password .Values.oidc.clientSecret (ternary (toJson $data) "" (ne .Values.existingSecret "")) | sha256sum }}{{ end }}
{{- printf "%s%s" (toJson $v) $secret | sha256sum | trunc 16 | quote }}
{{- end }}
