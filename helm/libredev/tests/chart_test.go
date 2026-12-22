package chart_test

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var updateGoldens = flag.Bool("update", false, "update golden render files")

func runHelm(t *testing.T, args ...string) (string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is required for chart render tests")
	}
	chart, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"template", "test", chart, "--namespace", "test"}
	cmd := exec.Command(helm, append(base, args...)...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func render(t *testing.T, args ...string) string {
	t.Helper()
	output, err := runHelm(t, args...)
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, output)
	}
	return output
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".yaml")
	if *updateGoldens {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("render differs from %s; rerun with -update after reviewing the change", path)
	}
}

func documentForNamespace(t *testing.T, rendered, kind, namespace string) string {
	t.Helper()
	for _, document := range strings.Split(rendered, "\n---\n") {
		if strings.Contains(document, "kind: "+kind+"\n") && strings.Contains(document, "namespace: "+namespace+"\n") {
			return document
		}
	}
	t.Fatalf("render does not contain %s in namespace %s:\n%s", kind, namespace, rendered)
	return ""
}

func TestDefaultGolden(t *testing.T) {
	got := render(t, "--set", "postgresql.auth.password=test-password")
	checkGolden(t, "default", got)
}

func TestExternalPostgresGolden(t *testing.T) {
	got := render(t,
		"--set", "postgresql.enabled=false",
		"--set", "postgres.url=postgresql://user:pass@database:5432/libredev",
	)
	checkGolden(t, "external-postgres", got)
}

func TestDeploymentDefaults(t *testing.T) {
	got := render(t,
		"--show-only", "templates/deployment.yaml",
		"--set", "postgresql.auth.password=test-password",
	)
	for _, unwanted := range []string{
		"livenessProbe:", "limits:", "--metrics-enable",
		"LIBREDEV_POSTGRES_URL", "LIBREDEV_PROMETHEUS_ADDRESS",
		"httpGet:", `path: "/healthz"`, `path: "/readyz"`,
	} {
		if strings.Contains(got, unwanted) {
			t.Errorf("default Deployment contains %q", unwanted)
		}
	}
	for _, wanted := range []string{
		"replicas: 1", "requests:", "cpu: 500m", "memory: 1Gi",
		"name: LIBREDEV_PG_CONNECTION_URL",
		// Direct container probe against the F7 loopback health listener.
		"readinessProbe:", "exec:", "- --url", "- http://127.0.0.1:9120",
		"- server", "- healthcheck",
		"terminationGracePeriodSeconds: 45",
	} {
		if !strings.Contains(got, wanted) {
			t.Errorf("default Deployment does not contain %q", wanted)
		}
	}
}

func TestMetricsCanonicalListener(t *testing.T) {
	got := render(t,
		"--show-only", "templates/deployment.yaml",
		"--set", "postgresql.auth.password=test-password",
		"--set", "metrics.enabled=true",
	)
	for _, wanted := range []string{
		"- name: LIBREDEV_METRICS_ENABLE\n              value: \"true\"",
		"- name: LIBREDEV_METRICS_ADDRESS\n              value: \"127.0.0.1:9121\"",
	} {
		if !strings.Contains(got, wanted) {
			t.Errorf("metrics render does not contain %q", wanted)
		}
	}
	// No pod-reachable metrics surface: the ops listener is loopback-only
	// until the ops token seam lands, so scraping the pod IP can only fail.
	for _, unwanted := range []string{
		"LIBREDEV_PROMETHEUS_ADDRESS", "0.0.0.0:9121", "name: metrics", "containerPort: 9121",
	} {
		if strings.Contains(got, unwanted) {
			t.Errorf("metrics render contains noncanonical setting %q", unwanted)
		}
	}
}

func TestMetricsNoScrapeSurfaceOutsidePod(t *testing.T) {
	got := render(t,
		"--set", "postgresql.auth.password=test-password",
		"--set", "metrics.enabled=true",
	)
	for _, unwanted := range []string{"prometheus.io/scrape", "port: 9121"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("metrics render exposes %q outside the pod", unwanted)
		}
	}
}

func TestMigrationHookOrdering(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantHook string
	}{
		{
			name:     "bundled Postgres first install follows database creation",
			args:     []string{"--set", "postgresql.auth.password=test-password"},
			wantHook: "post-install,pre-upgrade",
		},
		{
			name: "external Postgres migrates before install",
			args: []string{
				"--set", "postgresql.enabled=false",
				"--set", "postgres.url=postgresql://user:pass@database:5432/libredev",
			},
			wantHook: "pre-install,pre-upgrade",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"--show-only", "templates/migration-job.yaml"}, test.args...)
			got := render(t, args...)
			if wanted := "helm.sh/hook: " + test.wantHook; !strings.Contains(got, wanted) {
				t.Errorf("migration Job does not contain %q:\n%s", wanted, got)
			}
		})
	}
}

func TestMigrationJobDoesNotAutomountToken(t *testing.T) {
	got := render(t,
		"--show-only", "templates/migration-job.yaml",
		"--set", "postgresql.auth.password=test-password",
	)
	if !strings.Contains(got, "automountServiceAccountToken: false") {
		t.Fatal("migration Job can mount the workspace ServiceAccount token")
	}
}

func TestWorkspaceNamespaceRBACOverrides(t *testing.T) {
	values := `
postgresql:
  auth:
    password: test-password
serviceAccount:
  workspaceNamespaces:
    - name: team-a
      workspacePerms: false
    - name: team-b
      enableDeployments: false
`
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	got := render(t, "--show-only", "templates/rbac.yaml", "--values", path)

	teamA := documentForNamespace(t, got, "Role", "team-a")
	if !strings.Contains(teamA, "deployments") {
		t.Error("team-a did not inherit enableDeployments")
	}
	for _, unwanted := range []string{"pods", "persistentvolumeclaims", "secrets", "services"} {
		if strings.Contains(teamA, unwanted) {
			t.Errorf("team-a Role contains %q despite workspacePerms=false", unwanted)
		}
	}

	teamB := documentForNamespace(t, got, "Role", "team-b")
	if !strings.Contains(teamB, "pods") {
		t.Error("team-b did not inherit workspacePerms")
	}
	if strings.Contains(teamB, "deployments") {
		t.Error("team-b Role contains deployments despite enableDeployments=false")
	}
}

func TestRenderOptionalSurfaces(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	values := `
image:
  digest: ` + digest + `
postgresql:
  auth:
    password: test-password
ingress:
  enabled: true
  className: traefik
  host: dev.example.com
  wildcardHost: "*.apps.example.com"
  tls:
    enabled: true
    secretName: dev-tls
serviceAccount:
  workspaceNamespaces:
    - name: team-a
extraObjects:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: chart-extra
    data:
      source: extra-objects
`
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	got := render(t, "--values", path)
	for _, wanted := range []string{
		"ghcr.io/willuhmjs/libredev@" + digest,
		"kind: Ingress",
		"host: \"dev.example.com\"",
		"host: \"*.apps.example.com\"",
		"secretName: \"dev-tls\"",
		"namespace: team-a",
		"name: chart-extra",
		"source: extra-objects",
	} {
		if !strings.Contains(got, wanted) {
			t.Errorf("render does not contain %q", wanted)
		}
	}
}

func TestExternalExistingSecret(t *testing.T) {
	got := render(t,
		"--set", "postgresql.enabled=false",
		"--set", "postgres.existingSecret=database-credentials",
	)
	if !strings.Contains(got, "name: database-credentials") {
		t.Fatal("external Secret name was not wired into the Deployment")
	}
	if strings.Contains(got, "name: test-libredev-config") {
		t.Fatal("chart rendered a managed Secret despite postgres.existingSecret")
	}
}

func TestSchemaRejectsInvalidValues(t *testing.T) {
	tests := map[string][]string{
		"multiple replicas":               {"--set", "replicaCount=2"},
		"bundled and URL sources":         {"--set", "postgres.url=postgresql://database/libredev"},
		"missing external source":         {"--set", "postgresql.enabled=false"},
		"ambiguous external sources":      {"--set", "postgresql.enabled=false", "--set", "postgres.url=postgresql://database/libredev", "--set", "postgres.existingSecret=database"},
		"ambiguous bundled password":      {"--set", "postgresql.auth.existingSecret=database", "--set", "postgresql.auth.password=secret"},
		"malformed image digest":          {"--set", "image.digest=sha256:abc"},
		"ingress without a host":          {"--set", "ingress.enabled=true"},
		"ingress TLS without secret":      {"--set", "ingress.enabled=true", "--set", "ingress.host=dev.example.com", "--set", "ingress.tls.enabled=true"},
		"ingress without a Service":       {"--set", "service.enabled=false", "--set", "ingress.enabled=true", "--set", "ingress.host=dev.example.com"},
		"implicit default ServiceAccount": {"--set", "serviceAccount.create=false"},
		"noncanonical HTTP address":       {"--set", "httpAddress=0.0.0.0:9000"},
		"noncanonical Service port":       {"--set", "service.port=8080"},
		"noncanonical metrics port":       {"--set", "metrics.enabled=true", "--set", "metrics.port=9120"},
		"public metrics bind":             {"--set", "metrics.enabled=true", "--set", "metrics.address=0.0.0.0"},
		"grace below the drain hard cap":  {"--set", "terminationGracePeriodSeconds=30"},
		"empty probe command":             {"--set", "probes.command={}"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			output, err := runHelm(t, args...)
			if err == nil {
				t.Fatalf("helm template unexpectedly succeeded:\n%s", output)
			}
			if !strings.Contains(output, "schema") && !strings.Contains(output, "required") {
				t.Fatalf("failure was not a values validation error: %v\n%s", err, output)
			}
		})
	}
}
