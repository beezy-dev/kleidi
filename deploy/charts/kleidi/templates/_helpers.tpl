{{/*
Expand the name of the chart.
*/}}
{{- define "kleidi.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "kleidi.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "kleidi.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "kleidi.labels" -}}
helm.sh/chart: {{ include "kleidi.chart" . }}
{{ include "kleidi.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
tier: control-plane
component: kleidi-kms-plugin
{{- end -}}

{{/*
Selector labels.
*/}}
{{- define "kleidi.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kleidi.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: kms-plugin
{{- end -}}

{{/*
ServiceAccount name.
*/}}
{{- define "kleidi.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (printf "%s-kms-plugin" (include "kleidi.fullname" .)) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Main container image tag.
*/}}
{{- define "kleidi.imageTag" -}}
{{- if .Values.image.tag -}}
{{- .Values.image.tag -}}
{{- else if eq .Values.provider "softhsm" -}}
{{- printf "hsm-v%s" .Chart.AppVersion -}}
{{- else -}}
{{- printf "pure-v%s" .Chart.AppVersion -}}
{{- end -}}
{{- end -}}

{{/*
Init container image tag (SoftHSM).
*/}}
{{- define "kleidi.initImageTag" -}}
{{- if .Values.initImage.tag -}}
{{- .Values.initImage.tag -}}
{{- else -}}
{{- printf "hsm-v%s" .Chart.AppVersion -}}
{{- end -}}
{{- end -}}

{{/*
Resolve config source ("hostPath", "configMap", or "secret") and guard cold-boot safety for staticPod.
*/}}
{{- define "kleidi.configSource" -}}
{{- if eq .Values.deploymentMode "staticPod" -}}
{{- if and (eq .Values.provider "hvault") (eq .Values.vault.authMethod "k8s") -}}
{{- fail "deploymentMode=staticPod cannot use vault.authMethod=k8s because static pods boot before kube-apiserver and have no ServiceAccount token; use vault.authMethod=cert or approle" -}}
{{- end -}}
{{- if or (eq .Values.config.source "configMap") (eq .Values.config.source "secret") -}}
{{- fail "deploymentMode=staticPod cannot use config.source=configMap or secret because static pods boot before kube-apiserver; use config.source=hostPath or auto" -}}
{{- end -}}
{{- "hostPath" -}}
{{- else -}}
{{- if eq .Values.config.source "auto" -}}
{{- if eq .Values.provider "softhsm" -}}
{{- "secret" -}}
{{- else -}}
{{- "configMap" -}}
{{- end -}}
{{- else -}}
{{- .Values.config.source -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Name of the ConfigMap or Secret holding config.json when mounted from Kubernetes API objects.
*/}}
{{- define "kleidi.configObjectName" -}}
{{- $src := include "kleidi.configSource" . -}}
{{- if eq $src "configMap" -}}
{{- default (printf "%s-config" (include "kleidi.fullname" .)) .Values.config.existingConfigMap -}}
{{- else if eq $src "secret" -}}
{{- default (printf "%s-config" (include "kleidi.fullname" .)) .Values.config.existingSecret -}}
{{- end -}}
{{- end -}}

{{/*
Resolve Vault authPath default based on vault.authMethod.
*/}}
{{- define "kleidi.vaultAuthPath" -}}
{{- if .Values.vault.authPath -}}
{{- .Values.vault.authPath -}}
{{- else if eq .Values.vault.authMethod "cert" -}}
{{- "cert" -}}
{{- else if eq .Values.vault.authMethod "approle" -}}
{{- "approle" -}}
{{- else -}}
{{- "kubernetes" -}}
{{- end -}}
{{- end -}}

{{/*
Whether ServiceAccount token automount is needed (only for Vault kubernetes auth).
*/}}
{{- define "kleidi.automountServiceAccountToken" -}}
{{- if and (eq .Values.provider "hvault") (eq .Values.vault.authMethod "k8s") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
Render provider config.json payload.
*/}}
{{- define "kleidi.configJSON" -}}
{{- if eq .Values.provider "tpm2" -}}
{{- $pcr := dict "enabled" .Values.tpm2.pcrPolicy.enabled -}}
{{- if .Values.tpm2.pcrPolicy.enabled -}}
{{- $_ := set $pcr "bank" .Values.tpm2.pcrPolicy.bank -}}
{{- $_ := set $pcr "pcrs" .Values.tpm2.pcrPolicy.pcrs -}}
{{- end -}}
{{- $cfg := dict "device" .Values.tpm2.device "keyDir" .Values.tpm2.keyDir "srkHandle" .Values.tpm2.srkHandle "autoInit" .Values.tpm2.autoInit "pcrPolicy" $pcr -}}
{{- if .Values.tpm2.authValueEnv -}}
{{- $_ := set $cfg "authValueEnv" .Values.tpm2.authValueEnv -}}
{{- end -}}
{{- if .Values.tpm2.authValueFile -}}
{{- $_ := set $cfg "authValueFile" .Values.tpm2.authValueFile -}}
{{- end -}}
{{- $cfg | toPrettyJson -}}
{{- else if eq .Values.provider "hvault" -}}
{{- $cfg := dict "namespace" .Values.vault.namespace "transitkey" .Values.vault.transitKey "address" .Values.vault.address "transitpath" .Values.vault.transitPath "authmethod" .Values.vault.authMethod "authpath" (include "kleidi.vaultAuthPath" .) -}}
{{- if eq .Values.vault.authMethod "k8s" -}}
{{- $_ := set $cfg "vaultrole" .Values.vault.vaultRole -}}
{{- else if eq .Values.vault.authMethod "cert" -}}
{{- if .Values.vault.caCert -}}
{{- $_ := set $cfg "caCert" .Values.vault.caCert -}}
{{- end -}}
{{- else if eq .Values.vault.authMethod "approle" -}}
{{- if .Values.vault.caCert -}}
{{- $_ := set $cfg "caCert" .Values.vault.caCert -}}
{{- end -}}
{{- $_ := set $cfg "appRoleRoleIdFile" .Values.vault.approle.roleIdFile -}}
{{- $_ := set $cfg "appRoleSecretIdFile" .Values.vault.approle.secretIdFile -}}
{{- end -}}
{{- $cfg | toPrettyJson -}}
{{- else if eq .Values.provider "softhsm" -}}
{{- $cfg := dict "tokenLabel" .Values.softhsm.tokenLabel "pin" .Values.softhsm.pin "path" .Values.softhsm.path "activeKeyLabel" .Values.softhsm.activeKeyLabel "keyLabels" .Values.softhsm.keyLabels -}}
{{- $cfg | toPrettyJson -}}
{{- end -}}
{{- end -}}

{{/*
Shared PodSpec rendered for both DaemonSet and Static Pod profiles.
*/}}
{{- define "kleidi.podSpec" -}}
{{- $cfgSrc := include "kleidi.configSource" . -}}
{{- $cfgObj := include "kleidi.configObjectName" . -}}
{{- $automount := include "kleidi.automountServiceAccountToken" . -}}
{{- if eq .Values.deploymentMode "daemonset" }}
serviceAccountName: {{ include "kleidi.serviceAccountName" . }}
automountServiceAccountToken: {{ $automount }}
{{- if .Values.nodeSelector }}
nodeSelector:
  {{- toYaml .Values.nodeSelector | nindent 2 }}
{{- end }}
{{- if .Values.tolerations }}
tolerations:
  {{- toYaml .Values.tolerations | nindent 2 }}
{{- end }}
{{- if .Values.affinity }}
affinity:
  {{- toYaml .Values.affinity | nindent 2 }}
{{- end }}
{{- end }}
hostNetwork: {{ .Values.hostNetwork }}
{{- if .Values.priorityClassName }}
priorityClassName: {{ .Values.priorityClassName }}
{{- end }}
{{- if .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml .Values.imagePullSecrets | nindent 2 }}
{{- end }}
securityContext:
  {{- $podSec := deepCopy .Values.podSecurityContext -}}
  {{- if and (eq .Values.provider "tpm2") (not (hasKey $podSec "supplementalGroups")) -}}
  {{- $_ := set $podSec "supplementalGroups" (list (int .Values.tpm2.tssGroupId)) -}}
  {{- end -}}
  {{- toYaml $podSec | nindent 2 }}
{{- if eq .Values.provider "softhsm" }}
initContainers:
  - name: kleidi-kms-init
    image: "{{ .Values.initImage.repository }}:{{ include "kleidi.initImageTag" . }}"
    imagePullPolicy: {{ .Values.initImage.pullPolicy }}
    args:
      - {{ .Values.config.mountPath }}
    securityContext:
      {{- toYaml .Values.securityContext | nindent 6 }}
    resources:
      {{- toYaml .Values.resources | nindent 6 }}
    volumeMounts:
      - name: softhsm-tokens
        mountPath: /var/lib/softhsm/tokens
      - name: kleidi-config
        mountPath: {{ .Values.config.mountPath }}
        {{- if ne $cfgSrc "hostPath" }}
        subPath: config.json
        {{- end }}
        readOnly: true
      - name: tmp
        mountPath: /tmp
{{- end }}
containers:
  - name: kleidi-kms-plugin
    image: "{{ .Values.image.repository }}:{{ include "kleidi.imageTag" . }}"
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    args:
      - -provider={{ .Values.provider }}
      - -mode={{ .Values.mode }}
      - -configfile={{ .Values.config.mountPath }}
      - -listen=unix://{{ .Values.socket.dir }}/{{ .Values.socket.fileName }}
      - -socket-mode={{ .Values.socket.mode }}
      {{- if .Values.metrics.enabled }}
      - -metrics-addr={{ .Values.metrics.bindAddress }}:{{ .Values.metrics.port }}
      {{- end }}
      {{- if .Values.debugMode }}
      - -debugmode
      {{- end }}
      {{- range .Values.extraArgs }}
      - {{ . | quote }}
      {{- end }}
    {{- $hasCertEnv := and (eq .Values.provider "hvault") (eq .Values.vault.authMethod "cert") }}
    {{- if or $hasCertEnv .Values.extraEnv }}
    env:
      {{- if $hasCertEnv }}
      - name: VAULT_CACERT
        value: {{ printf "%s/ca.crt" .Values.vault.tls.mountPath | quote }}
      - name: VAULT_CLIENT_CERT
        value: {{ printf "%s/client.crt" .Values.vault.tls.mountPath | quote }}
      - name: VAULT_CLIENT_KEY
        value: {{ printf "%s/client.key" .Values.vault.tls.mountPath | quote }}
      {{- end }}
      {{- with .Values.extraEnv }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
    {{- end }}
    {{- $ctrSec := deepCopy .Values.securityContext -}}
    {{- if and (eq .Values.provider "tpm2") .Values.tpm2.privileged -}}
    {{- $_ := set $ctrSec "privileged" true -}}
    {{- $_ := set $ctrSec "allowPrivilegeEscalation" true -}}
    {{- end }}
    securityContext:
      {{- toYaml $ctrSec | nindent 6 }}
    {{- if .Values.metrics.enabled }}
    ports:
      - name: metrics
        containerPort: {{ .Values.metrics.port }}
        protocol: TCP
    livenessProbe:
      httpGet:
        host: {{ ternary "127.0.0.1" .Values.metrics.bindAddress (or (eq .Values.metrics.bindAddress "0.0.0.0") (eq .Values.metrics.bindAddress "")) }}
        port: {{ .Values.metrics.port }}
        path: /healthz
      initialDelaySeconds: 5
      periodSeconds: 15
    readinessProbe:
      httpGet:
        host: {{ ternary "127.0.0.1" .Values.metrics.bindAddress (or (eq .Values.metrics.bindAddress "0.0.0.0") (eq .Values.metrics.bindAddress "")) }}
        port: {{ .Values.metrics.port }}
        path: /healthz
      initialDelaySeconds: 2
      periodSeconds: 5
    {{- end }}
    resources:
      {{- $res := deepCopy .Values.resources -}}
      {{- if and (eq .Values.provider "tpm2") .Values.tpm2.devicePluginResource -}}
      {{- $req := default (dict) (index $res "requests") -}}
      {{- $_ := set $req .Values.tpm2.devicePluginResource 1 -}}
      {{- $_ := set $res "requests" $req -}}
      {{- $lim := default (dict) (index $res "limits") -}}
      {{- $_ := set $lim .Values.tpm2.devicePluginResource 1 -}}
      {{- $_ := set $res "limits" $lim -}}
      {{- end }}
      {{- toYaml $res | nindent 6 }}
    volumeMounts:
      - name: sock
        mountPath: {{ .Values.socket.dir }}
      - name: kleidi-config
        mountPath: {{ .Values.config.mountPath }}
        {{- if ne $cfgSrc "hostPath" }}
        subPath: config.json
        {{- end }}
        readOnly: true
      {{- if eq .Values.provider "tpm2" }}
      {{- if and .Values.tpm2.hostDevice.enabled (not .Values.tpm2.devicePluginResource) }}
      - name: tpmrm0
        mountPath: {{ .Values.tpm2.device }}
      {{- end }}
      - name: tpm2-state
        mountPath: {{ dir .Values.tpm2.keyDir }}
      {{- else if eq .Values.provider "hvault" }}
      {{- if or (eq .Values.vault.authMethod "cert") (eq .Values.vault.authMethod "approle") }}
      - name: kleidi-tls
        mountPath: {{ .Values.vault.tls.mountPath }}
        readOnly: true
      {{- end }}
      {{- if eq .Values.vault.authMethod "approle" }}
      - name: kleidi-vault
        mountPath: {{ .Values.vault.approle.mountPath }}
        readOnly: true
      {{- end }}
      {{- else if eq .Values.provider "softhsm" }}
      - name: softhsm-tokens
        mountPath: /var/lib/softhsm/tokens
      - name: tmp
        mountPath: /tmp
      {{- end }}
      {{- with .Values.extraVolumeMounts }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
volumes:
  - name: sock
    hostPath:
      path: {{ .Values.socket.dir }}
      type: DirectoryOrCreate
  - name: kleidi-config
    {{- if eq $cfgSrc "hostPath" }}
    hostPath:
      path: {{ .Values.config.hostPath }}
      type: File
    {{- else if eq $cfgSrc "configMap" }}
    configMap:
      name: {{ $cfgObj }}
      defaultMode: 0440
    {{- else if eq $cfgSrc "secret" }}
    secret:
      secretName: {{ $cfgObj }}
      defaultMode: 0440
    {{- end }}
  {{- if eq .Values.provider "tpm2" }}
  {{- if and .Values.tpm2.hostDevice.enabled (not .Values.tpm2.devicePluginResource) }}
  - name: tpmrm0
    hostPath:
      path: {{ .Values.tpm2.device }}
      type: CharDevice
  {{- end }}
  - name: tpm2-state
    hostPath:
      path: {{ .Values.tpm2.hostStateDir }}
      type: DirectoryOrCreate
  {{- else if eq .Values.provider "hvault" }}
  {{- if or (eq .Values.vault.authMethod "cert") (eq .Values.vault.authMethod "approle") }}
  - name: kleidi-tls
    {{- if and (ne .Values.deploymentMode "staticPod") .Values.vault.tls.existingSecret }}
    secret:
      secretName: {{ .Values.vault.tls.existingSecret }}
      defaultMode: 0440
    {{- else }}
    hostPath:
      path: {{ .Values.vault.tls.hostPath }}
      type: Directory
    {{- end }}
  {{- end }}
  {{- if eq .Values.vault.authMethod "approle" }}
  - name: kleidi-vault
    {{- if and (ne .Values.deploymentMode "staticPod") .Values.vault.approle.existingSecret }}
    secret:
      secretName: {{ .Values.vault.approle.existingSecret }}
      defaultMode: 0440
    {{- else }}
    hostPath:
      path: {{ .Values.vault.approle.hostPath }}
      type: Directory
    {{- end }}
  {{- end }}
  {{- else if eq .Values.provider "softhsm" }}
  - name: softhsm-tokens
    hostPath:
      path: {{ .Values.softhsm.hostTokensDir }}
      type: DirectoryOrCreate
  - name: tmp
    emptyDir: {}
  {{- end }}
  {{- with .Values.extraVolumes }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- end -}}
