package remnabackup

import (
	"bytes"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"strings"
)

const nodeCertDir = "/etc/letsencrypt"

func nodeTLSVolume(raw []byte) ([]byte, error) {
	if _, e := composeImageField(raw, "remnanode", officialNode); e != nil {
		return nil, e
	}
	var doc yaml.Node
	if e := yaml.Unmarshal(raw, &doc); e != nil {
		return nil, e
	}
	services, e := mappingField(doc.Content[0], "services")
	if e != nil {
		return nil, e
	}
	service, e := mappingField(services, "remnanode")
	if e != nil {
		return nil, e
	}
	if service.Style&yaml.FlowStyle != 0 {
		return nil, errors.New("для добавления тома требуется блочный YAML сервиса remnanode")
	}
	var volumes *yaml.Node
	for i := 0; i < len(service.Content); i += 2 {
		k := service.Content[i]
		if k.Value == "<<" || k.Value == "extends" {
			return nil, errors.New("унаследованные тома требуют явного описания в Compose")
		}
		if k.Value == "volumes" {
			if volumes != nil {
				return nil, errors.New("повтор volumes")
			}
			volumes = service.Content[i+1]
		}
	}
	pos, indent := service.Line-1, service.Column-1
	text := strings.Repeat(" ", indent) + "volumes:\n" + strings.Repeat(" ", indent+2) + "- /etc/letsencrypt:/etc/letsencrypt:ro\n"
	if volumes != nil {
		if volumes.Kind != yaml.SequenceNode || volumes.Anchor != "" {
			return nil, errors.New("неоднозначный список томов")
		}
		for _, v := range volumes.Content {
			if v.Kind == yaml.ScalarNode {
				fields := strings.Split(v.Value, ":")
				if len(fields) == 1 && fields[0] == nodeCertDir {
					return nil, errors.New("каталог сертификатов занят томом Docker")
				}
				if len(fields) > 1 && fields[1] == nodeCertDir {
					if v.Value == nodeCertDir+":"+nodeCertDir+":ro" {
						return raw, nil
					}
					return nil, errors.New("каталог сертификатов уже занят другим томом или разрешает запись")
				}
			} else if v.Kind == yaml.MappingNode {
				var mount struct {
					Type, Source, Target string
					ReadOnly             bool `yaml:"read_only"`
				}
				if e := v.Decode(&mount); e != nil {
					return nil, e
				}
				if mount.Target == nodeCertDir {
					if mount.Type == "bind" && mount.Source == nodeCertDir && mount.ReadOnly {
						return raw, nil
					}
					return nil, errors.New("несовместимый том сертификатов")
				}
			} else {
				return nil, errors.New("ожидался явный том Compose")
			}
		}
		if volumes.Style&yaml.FlowStyle != 0 || len(volumes.Content) == 0 {
			return nil, errors.New("для дополнения volumes требуется блочный список")
		}
		pos = volumes.Line - 1
		// The sequence node begins at the dash, including for long-form mounts.
		text = strings.Repeat(" ", volumes.Column-1) + "- /etc/letsencrypt:/etc/letsencrypt:ro\n"
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	if pos < 0 || pos >= len(lines) {
		return nil, fmt.Errorf("не удалось найти строку списка томов")
	}
	if bytes.Contains(raw, []byte("\r\n")) {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	offset := 0
	for _, l := range lines[:pos] {
		offset += len(l)
	}
	out := make([]byte, 0, len(raw)+len(text))
	out = append(out, raw[:offset]...)
	out = append(out, text...)
	out = append(out, raw[offset:]...)
	return out, nil
}

// NodeTLSVolume modifies only the enrolled Remnanode service. Its rollback
// closure compares revisions before restoring the original bytes.
func NodeTLSVolume(path string) (changed bool, rollback func() error, err error) {
	raw, _, err := readManifest(path)
	if err != nil {
		return false, nil, err
	}
	next, err := nodeTLSVolume(raw)
	if err != nil || bytes.Equal(raw, next) {
		return false, nil, err
	}
	check, err := nodeTLSVolume(next)
	if err != nil || !bytes.Equal(check, next) {
		return false, nil, errors.New("не удалось подтвердить вставку тома")
	}
	if err = replaceManifest(path, fingerprint(raw), next); err != nil {
		return false, nil, err
	}
	return true, func() error { return replaceManifest(path, fingerprint(next), raw) }, nil
}
