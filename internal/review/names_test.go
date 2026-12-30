package review

import "testing"

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "Northwind.Example.", want: "northwind.example"},
		{in: "_dmarc.northwind.example", want: "_dmarc.northwind.example"},
		{in: "northwind", wantErr: true},
		{in: "north_wind.example", wantErr: true},
		{in: "-bad.example", wantErr: true},
		{in: "bad-.example", wantErr: true},
		{in: "north..example", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := NormalizeName(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsOwned(t *testing.T) {
	owned := map[string]struct{}{
		"northwind.example": {},
		"northwind.test":    {},
	}
	tests := []struct {
		name string
		want bool
	}{
		{name: "northwind.example", want: true},
		{name: "www.northwind.example", want: true},
		{name: "northwind.test", want: true},
		{name: "northw1nd.example", want: false},
		{name: "notnorthwind.example", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsOwned(tt.name, owned); got != tt.want {
				t.Fatalf("IsOwned(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}
