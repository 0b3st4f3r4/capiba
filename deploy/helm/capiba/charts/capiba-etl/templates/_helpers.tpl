{{- define "capiba-etl.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-etl.fullname" -}}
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

{{- define "capiba-etl.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-etl.labels" -}}
helm.sh/chart: {{ include "capiba-etl.chart" . }}
app.kubernetes.io/name: {{ include "capiba-etl.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: capiba
app.kubernetes.io/component: etl
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "capiba-etl.pvcName" -}}
{{- $global := .Values.global | default dict -}}
{{- $pers := $global.persistence | default dict -}}
{{- if $pers.existingClaim -}}
{{- $pers.existingClaim -}}
{{- else -}}
{{- printf "%s-data" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-etl.secretName" -}}
{{- $global := .Values.global | default dict -}}
{{- $sec := $global.secrets | default dict -}}
{{- if $sec.existingSecret -}}
{{- $sec.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-etl.image" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $repo := $img.repository | default "capiba" -}}
{{- $tag := $img.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{- define "capiba-etl.pullPolicy" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $img.pullPolicy | default "IfNotPresent" -}}
{{- end -}}

{{- define "capiba-etl.cronjob" -}}
{{- $root := .root -}}
{{- $cfg := .cfg -}}
{{- $global := $root.Values.global | default dict -}}
{{- $env := $global.env | default dict -}}
{{- $envFile := $global.envFile | default dict -}}
{{- $envFileSecret := $envFile.secretName | default "" -}}
{{- $envFileMount := $envFile.mountPath | default "/etc/capiba-env" -}}
{{- $pers := $global.persistence | default dict -}}
{{- $db := $global.database | default dict -}}
{{- $dbBackend := $db.backend | default "sqlite" -}}
{{- $isPg := eq $dbBackend "postgres" -}}
{{- $secretName := include "capiba-etl.secretName" $root -}}
{{- $dbSecretName := $db.existingSecret | default $secretName -}}
{{- $dbPath := $env.dbPath | default "/app/data/capiba_brasil.db" -}}
{{- $persEnabled := true -}}
{{- if hasKey $pers "enabled" -}}
{{- $persEnabled = $pers.enabled -}}
{{- end -}}
apiVersion: batch/v1
kind: CronJob
metadata:
  name: {{ include "capiba-etl.fullname" $root }}-{{ .nameSuffix }}
  labels:
    {{- include "capiba-etl.labels" $root | nindent 4 }}
spec:
  schedule: {{ $cfg.schedule | quote }}
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: {{ $cfg.successfulJobsHistoryLimit | default 3 }}
  failedJobsHistoryLimit: {{ $cfg.failedJobsHistoryLimit | default 3 }}
  jobTemplate:
    spec:
      template:
        metadata:
          labels:
            {{- include "capiba-etl.labels" $root | nindent 12 }}
        spec:
          restartPolicy: OnFailure
          securityContext:
            runAsNonRoot: true
            runAsUser: 10001
            runAsGroup: 10001
            fsGroup: 10001
            seccompProfile:
              type: RuntimeDefault
          {{- if not $isPg }}
          affinity:
            podAffinity:
              requiredDuringSchedulingIgnoredDuringExecution:
                - labelSelector:
                    matchLabels:
                      app.kubernetes.io/name: capiba-api
                      app.kubernetes.io/instance: {{ $root.Release.Name }}
                  topologyKey: kubernetes.io/hostname
          {{- end }}
          containers:
            - name: {{ .containerName }}
              image: {{ include "capiba-etl.image" $root | quote }}
              imagePullPolicy: {{ include "capiba-etl.pullPolicy" $root }}
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities:
                  drop:
                    - ALL
              args:
                {{- range .args }}
                - {{ . | quote }}
                {{- end }}
                {{- if not $isPg }}
                - --db-path
                - {{ $dbPath | quote }}
                {{- end }}
              env:
                - name: CAPIBA_OLTP_BACKEND
                  value: {{ $dbBackend | quote }}
                {{- if $isPg }}
                - name: CAPIBA_DATABASE_URL
                  valueFrom:
                    secretKeyRef:
                      name: {{ $dbSecretName }}
                      key: CAPIBA_DATABASE_URL
                {{- end }}
                - name: CAPIBA_SALT
                  valueFrom:
                    secretKeyRef:
                      name: {{ $secretName }}
                      key: CAPIBA_SALT
                - name: CAPIBA_SIGNING_SEED
                  valueFrom:
                    secretKeyRef:
                      name: {{ $secretName }}
                      key: CAPIBA_SIGNING_SEED
                      optional: true
                - name: RUST_LOG
                  value: {{ $env.rustLog | default "info" | quote }}
                {{- if $envFileSecret }}
                - name: CAPIBA_ENV_FILE
                  value: {{ printf "%s/.env" $envFileMount | quote }}
                {{- end }}
              resources:
                {{- toYaml $root.Values.resources | nindent 16 }}
              volumeMounts:
                - name: data
                  mountPath: /app/data
                - name: tmp
                  mountPath: /tmp
                {{- if $envFileSecret }}
                - name: dotenv-secret
                  mountPath: {{ $envFileMount | quote }}
                  readOnly: true
                {{- end }}
          volumes:
            - name: tmp
              emptyDir: {}
            - name: data
              {{- if and $persEnabled (not $isPg) }}
              persistentVolumeClaim:
                claimName: {{ include "capiba-etl.pvcName" $root }}
              {{- else }}
              emptyDir: {}
              {{- end }}
            {{- if $envFileSecret }}
            - name: dotenv-secret
              secret:
                secretName: {{ $envFileSecret | quote }}
                optional: true
            {{- end }}
{{- end -}}
