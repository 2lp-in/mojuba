# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Sessão SCRAM de cliente (#2): `SessaoScram` pura e sem I/O
  (escolha de mecanismo por nome exato, SCRAM-SHA-256 → SCRAM-SHA-1,
  channel binding declarado `None`, laço challenge/response e
  verificação do `<success/>` com o frame decodificado dentro da
  sessão), erros nomeados por estágio e os testes de contrato das
  lições do lauda#314 contra servidor encenado à mão. Desenho em
  `docs/dev/sessao-scram.md`.
- Inicialização do repositório em conformidade com a norma GOST v3
  (Dia Zero, #1): anatomia `.gost/`, licença GPL-3.0-or-later,
  esqueleto da crate e CI no modelo canônico (Forgejo + espelho de
  checks no GitHub).
