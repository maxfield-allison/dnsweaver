package helm_test

import (
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	kubeYAML "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/maxfield-allison/dnsweaver/internal/config"
)

func renderChart(t *testing.T, template, values string) []byte {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is required for the chart render tests")
	}

	lint := exec.CommandContext(t.Context(), helm, "lint", "dnsweaver", "--values", "-") //nolint:gosec // Helm receives only fixture values.
	lint.Stdin = strings.NewReader(values)
	if output, err := lint.CombinedOutput(); err != nil {
		t.Errorf("helm lint: %v\n%s", err, output)
	}

	render := exec.CommandContext(t.Context(), helm, "template", "chart-test", "dnsweaver",
		"--dry-run=client", "--show-only", template, "--values", "-") //nolint:gosec // Helm renders a local chart and fixture values.
	render.Stdin = strings.NewReader(values)
	output, err := render.Output()
	if err != nil {
		t.Fatalf("helm template %s: %v", template, err)
	}
	return output
}

func TestChartExistingSecret(t *testing.T) {
	tests := []struct {
		name     string
		values   string
		secret   string
		extraEnv bool
	}{
		{name: "unset", values: "{}"},
		{name: "numeric name", values: `existingSecret: "1234"`, secret: "1234"},
		{name: "boolean name", values: `existingSecret: "true"`, secret: "true"},
		{name: "ordinary name with extra env", secret: "my-secret", extraEnv: true, values: `
existingSecret: my-secret
extraEnv:
  - name: DNSWEAVER_INTERNAL_TOKEN
    valueFrom:
      secretKeyRef:
        name: explicit-secret
        key: token
  - name: DNSWEAVER_INTERNAL_ZONE
    value: example.invalid
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := renderChart(t, "templates/deployment.yaml", tt.values)

			var deployment appsv1.Deployment
			if err := kubeYAML.Unmarshal(output, &deployment); err != nil {
				t.Fatalf("decode Deployment: %v", err)
			}
			if len(deployment.Spec.Template.Spec.Containers) != 1 {
				t.Fatalf("expected one container, got %d", len(deployment.Spec.Template.Spec.Containers))
			}
			container := deployment.Spec.Template.Spec.Containers[0]
			var wantEnvFrom []corev1.EnvFromSource
			if tt.secret != "" {
				wantEnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: tt.secret},
				}}}
			}
			if !reflect.DeepEqual(container.EnvFrom, wantEnvFrom) {
				t.Fatalf("envFrom = %v, want %v", container.EnvFrom, wantEnvFrom)
			}

			wantEnv := []corev1.EnvVar{{Name: "DNSWEAVER_PLATFORM", Value: "kubernetes"}}
			if tt.extraEnv {
				wantEnv = append(wantEnv, corev1.EnvVar{
					Name: "DNSWEAVER_INTERNAL_TOKEN",
					ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "explicit-secret"},
						Key:                  "token",
					}},
				}, corev1.EnvVar{Name: "DNSWEAVER_INTERNAL_ZONE", Value: "example.invalid"})
			}
			if !reflect.DeepEqual(container.Env, wantEnv) {
				t.Errorf("env = %v, want %v", container.Env, wantEnv)
			}
		})
	}
}

func TestChartNamespaces(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   []string
	}{
		{name: "unset", values: "{}"},
		{name: "empty list", values: "config: {kubernetes: {namespaces: []}}"},
		{name: "empty string", values: `config: {kubernetes: {namespaces: ""}}`},
		{name: "list", values: "config: {kubernetes: {namespaces: [apps, media]}}", want: []string{"apps", "media"}},
		{name: "comma-separated", values: `config: {kubernetes: {namespaces: "apps, , media"}}`, want: []string{"apps", "media"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := renderChart(t, "templates/configmap.yaml", tt.values)

			var configMap corev1.ConfigMap
			if err := kubeYAML.Unmarshal(output, &configMap); err != nil {
				t.Fatalf("decode ConfigMap: %v", err)
			}
			var file config.FileConfig
			if err := yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &file); err != nil {
				t.Fatalf("decode dnsweaver configuration: %v", err)
			}
			if file.Kubernetes == nil {
				t.Fatal("missing kubernetes configuration")
			}
			if !slices.Equal(file.Kubernetes.Namespaces, tt.want) {
				t.Errorf("namespaces = %q, want %q", file.Kubernetes.Namespaces, tt.want)
			}
		})
	}
}
