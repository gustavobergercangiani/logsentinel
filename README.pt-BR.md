# LogSentinel


[![CI](https://github.com/gustavobergercangiani/logsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/gustavobergercangiani/logsentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)

[English](README.md) | **Português (Brasil)**

Analisador de logs SSH em Python para identificar possíveis ataques de força bruta e consultar a reputação dos IPs suspeitos no AbuseIPDB.

## Sobre o projeto

Desenvolvi este projeto como parte dos meus estudos em Segurança da Informação, buscando aplicar na prática os conhecimentos adquiridos sobre análise de logs, correlação de eventos, automação com Python e Threat Intelligence. Durante o desenvolvimento, utilizei assistência de IA, estudei o funcionamento do código e realizei testes locais para validar as funcionalidades da ferramenta.

O objetivo é automatizar uma tarefa comum na análise de segurança: procurar tentativas repetidas de autenticação em arquivos de log. Em vez de verificar as linhas manualmente, o LogSentinel extrai os eventos de falha, agrupa as tentativas por IP e gera um relatório com os casos que atingem o limite definido.

O projeto é voltado ao estudo de Blue Team, análise de logs e Threat Intelligence. A consulta externa é opcional; a detecção funciona sem internet e sem chave de API.

## Como funciona

1. O parser usa expressões regulares (`re`) para extrair horário, IP e usuário das mensagens `Failed password` do OpenSSH.
2. O motor agrupa as falhas por IP, ordena os eventos e usa uma janela deslizante de 120 segundos. Se houver seis ou mais falhas dentro desse intervalo, gera um incidente suspeito.
3. Janelas que compartilham eventos são agrupadas no mesmo incidente para evitar alertas repetidos. O relatório registra o total da sequência e o pico de falhas em uma janela.
4. Com a opção `--enrich`, o AbuseIPDB consulta a reputação dos IPs públicos detectados (score, país, provedor e denúncias). Cada IP é consultado apenas uma vez por execução.
5. Os incidentes são exibidos no terminal e exportados para JSON e CSV.

## Requisitos

- Python 3.10 ou superior
- `requests` e `python-dotenv` para o enriquecimento via API e execução de todos os testes

## Instalação

```bash
git clone https://github.com/gustavobergercangiani/logsentinel.git
cd logsentinel
python -m venv .venv
```

Ative o ambiente virtual:

- Windows (PowerShell): `.\.venv\Scripts\Activate.ps1`
- Windows (CMD): `.venv\Scripts\activate.bat`
- Linux/macOS: `source .venv/bin/activate`

```bash
python -m pip install -r requirements.txt
```

Caso não tenha o Git instalado, também é possível baixar o projeto em formato ZIP, extrair os arquivos e executar os comandos dentro da pasta do projeto.

## Teste rápido (sem API)

```bash
python logsentinel.py samples/auth.log --year 2026
```

Saída esperada:

```text
Lines: 17 | Parsed failures: 15 | Incidents: 2
[HIGH] 203.0.113.42 | 7 failures | peak: 7/120s | TI: disabled
[HIGH] 198.51.100.17 | 6 failures | peak: 6/120s | TI: disabled
Reports: reports/incidents.json, reports/incidents.csv
```

Os separadores de caminho variam conforme o sistema operacional. Os endereços dos arquivos de exemplo pertencem a faixas reservadas para documentação; não representam ataques reais. O arquivo `samples/normal.log` contém apenas eventos que não atingem o limiar de detecção.

```bash
python logsentinel.py samples/normal.log
```

## Threat Intelligence (opcional)

1. Crie uma conta em [AbuseIPDB](https://www.abuseipdb.com/) e gere uma chave na área de API.
2. Copie `.env.example` para `.env` na raiz do projeto e preencha a variável abaixo com sua própria chave.

```dotenv
ABUSEIPDB_API_KEY=
```

3. Execute a ferramenta com um arquivo de logs autorizado e a opção `--enrich`:

```bash
python logsentinel.py samples/auth.log --year 2026 --enrich
```

Nos exemplos, os IPs são reservados e o resultado será `non_public_ip`, sem enviar consultas. Para verificar a integração real, use logs que você tenha autorização para analisar e que contenham IPs públicos suspeitos. O teste automatizado simula uma resposta válida da API, além de erros de rede e limite de requisições.

O enriquecimento não altera a regra de detecção. Um IP sem denúncias ainda pode gerar um alerta, e uma pontuação elevada não prova que o responsável pelo endereço cometeu um ataque. A ferramenta não envia denúncias ao AbuseIPDB, nem bloqueia endereços. Consultar a API transmite o IP suspeito a um terceiro; confirme se isso é permitido pela política de segurança do ambiente.

## Opções de execução

| Opção | Função |
| --- | --- |
| `--min-attempts 6` | Quantidade mínima de falhas por janela. |
| `--window-seconds 120` | Duração da janela, incluindo seus limites. |
| `--year 2026` | Ano de logs syslog tradicionais sem ano. |
| `--utc-offset=-03:00` | Fuso fixo para registros sem offset (padrão UTC). |
| `--output reports` | Diretório de saída. |
| `--enrich` | Ativa a consulta externa. |

```bash
python logsentinel.py samples/auth.log --year 2026 --min-attempts 6 --window-seconds 120
python logsentinel.py /var/log/auth.log --year 2026 --utc-offset=-03:00
```

O segundo exemplo é para sistemas Linux que armazenam logs nesse caminho, e exige permissão de leitura. Não execute como root apenas para facilitar o teste: prefira uma cópia autorizada do arquivo. Use o ano e fuso corretos para o ambiente analisado.

## Relatórios

Os arquivos são gerados em `reports/` por padrão, e sobrescritos a cada execução. Os exemplos de saída estão em `examples/`.

Campos principais: IP, severidade `HIGH`, regra, início e fim em UTC, total de falhas agrupadas, pico dentro da janela, usuários e status do enriquecimento. `HIGH` é uma classificação local de triagem, não uma avaliação da API. Os usuários no CSV são armazenados como uma lista JSON.

Estados do enriquecimento: `disabled`, `non_public_ip`, `missing_api_key`, `ok`, `timeout`, `rate_limited`, `request_error`, `http_error` e `invalid_response`. Mesmo se a consulta falhar, a detecção local é preservada.

## Estrutura

```text
logsentinel/
├── logsentinel.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── samples/
│   ├── auth.log
│   └── normal.log
├── examples/
│   ├── incidents.json
│   └── incidents.csv
└── tests/
    └── test_logsentinel.py
```

## Testes

```bash
python -m unittest discover -s tests -v
```

Os testes não fazem chamadas reais à API. Eles cobrem parsing, IPv6, ordenação de eventos, limites da janela, agrupamento de incidentes, falhas da API e geração dos relatórios.

## Integração Contínua (CI)

O projeto utiliza GitHub Actions para executar automaticamente os 18 testes sempre que uma atualização é enviada à branch `main` ou quando um pull request é direcionado a ela.

Os testes são executados em Ubuntu, utilizando Python 3.10 e 3.12, sem necessidade de uma chave real do AbuseIPDB.

A integração real com a API também foi validada no ambiente de desenvolvimento local.

[Consultar execuções do GitHub Actions](https://github.com/gustavobergercangiani/logsentinel/actions)

## Limitações e próximos passos

- Esta versão analisa falhas de senha do OpenSSH em syslog tradicional ou ISO 8601; não é um parser genérico para Apache, Nginx, Windows ou journald binário.
- Os registros tradicionais não incluem ano ou fuso; se o arquivo atravessar a virada do ano ou uma mudança de fuso, separe os períodos antes de analisar.
- A análise é em lote e mantém os eventos em memória. Não há monitoramento em tempo real nem deduplicação de linhas idênticas.
- A regra pode gerar falsos positivos em redes compartilhadas ou por erros de usuários legítimos. Ataques distribuídos ou muito lentos podem não ser identificados.
- Possíveis melhorias: suporte a outros formatos, modo de acompanhamento contínuo, detecção de password spraying e integração com SIEM.

## Segurança

A chave fica em `.env` ou em variável de ambiente. O `.gitignore` exclui arquivos de configuração sensíveis, relatórios locais e logs reais (`*.log`), com exceção dos exemplos em `samples/`. Evite publicar dados pessoais ou logs de produção. Campos do CSV recebem tratamento básico contra injeção de fórmulas.

## Referências

- [AbuseIPDB API v2](https://docs.abuseipdb.com/)
- [Python — re](https://docs.python.org/3/library/re.html)
- [MITRE ATT&CK — T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
