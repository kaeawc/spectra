//go:build !darwin

package storagestate

// collectMounts has no live source off macOS; only an injected one answers.
func collectMounts(run CmdRunner, source func() ([]DarwinMount, error)) ([]Mount, error) {
	if source == nil {
		return nil, nil
	}
	raw, err := source()
	if err != nil {
		return nil, err
	}
	return convertMounts(raw, run), nil
}
