<!-- ©AngelaMos | 2026 -->
<!-- DEMO.md -->

<div align="center">

```ruby
██╗  ██╗ █████╗ ███████╗██╗  ██╗ ██████╗██████╗  █████╗  ██████╗██╗  ██╗███████╗██████╗
██║  ██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
███████║███████║███████╗███████║██║     ██████╔╝███████║██║     █████╔╝ █████╗  ██████╔╝
██╔══██║██╔══██║╚════██║██╔══██║██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗
██║  ██║██║  ██║███████║██║  ██║╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
```

**Demonstração e Prévia**

<br>

<a href="https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/hash-cracker">
  <img src="https://img.shields.io/badge/C++23-Multi--threaded-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" alt="C++23"/>
</a>

<br>

```ruby
./install.sh    →    hashcracker --hash <hash> --wordlist <list>
```

<br>

[Ataque de Dicionário](#dictionary-attack) · [Mutações Baseadas em Regras](#rule-based-mutations)

</div>

---

### Ataque de Dicionário

Varredura de wordlist mapeada em memória com tipo de hash detectado automaticamente, trabalho particionado entre todos os núcleos, com barra de progresso em tempo real e taxa de transferência h/s

![Ataque de Dicionário](assets/dictionary.png)

---

### Mutações Baseadas em Regras

Regras de mutação expandem uma wordlist de 10K para 20,1M de candidatos com transformações de capitalização, leet, anexação de dígitos, inversão e alternância de caixa aplicadas por palavra

![Mutações Baseadas em Regras](assets/rules.png)

---

### Desafio 7 · Rainbow table de SHA-256

Da raiz do projeto, configure a build com CMake 3.25 ou superior, compilador C++23, ccache, OpenSSL e Boost Program Options. Na primeira configuração, o CMake obtém o código do GoogleTest.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
cmake --build build --parallel
ctest --test-dir build --output-on-failure
cli="$PWD/build/hashcracker"
demo_dir=$(mktemp -d)
```

#### Base comum

Mostre o dicionário do README, a geração de candidatos em força bruta e as mutações de regras. Os testes de particionamento verificam que as fatias, juntas, cobrem o mesmo conjunto da execução serial e que cada candidato pertence a uma só fatia.

```bash
password=5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
"$cli" --hash "$password" --wordlist wordlists/10k-most-common.txt --threads 4
"$cli" --hash 2c3a4249d77070058649dbd822dcaf7957586fce428cfb2ca88b94741eda8b07 \
  --bruteforce --charset lower,digits --max-length 2 --threads 3
"$cli" --hash 19513fdc9da4fb72a4a05eb66917548d3c90ff94d5419e1f2363eea89dfee1dd \
  --wordlist tests/data/small_wordlist.txt --rules --chain-rules --threads 3
```

Os resultados são `password`, `a2` e `Password1`. Em um terminal interativo, compare a seleção automática ambígua do primeiro comando com a seleção explícita abaixo. Uma busca maior deixa a barra de progresso visível por mais tempo. O último comando se esgota com código 1.

```bash
"$cli" --type sha3-256 --hash c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484 \
  --wordlist tests/data/small_wordlist.txt
"$cli" --type sha3-512 \
  --hash e9a75486736a550af4fea861e2378305c4a555a05094dee1dca2f68afea49cc3a50e8de6ea131ea521311f4d6fb054a146e8282f8e35ff2e6368c1a62e909716 \
  --wordlist tests/data/small_wordlist.txt
"$cli" --type sha256 --bruteforce --charset lower --max-length 4 --threads 4 \
  --hash ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
```

No lote, a ferramenta percorre o dicionário uma vez para todos os alvos. Ela informa o resultado de cada linha na ordem do arquivo. Um alvo ausente ou uma linha inválida faz o lote retornar 1.

```bash
printf '%s\n' "$password" 3cbdbe4ce19f8a30126472416497822f79d1e3c4885ba6aad6e90ad2eaf45c2b \
  'linha-invalida' > "$demo_dir/targets.txt"
"$cli" --batch "$demo_dir/targets.txt" --type sha256 --wordlist tests/data/small_wordlist.txt
```

#### Uma cadeia real da tabela

```text
 início                                                    fim gravado
  aaa ──H,R₀──▶ ecb ──H,R₁──▶ abf ──H,R₂──▶ ffc ──H,R₃──▶ dec ──H,R₄──▶ edd ──H,R₅──▶ bee
```

Em cada seta, `H` calcula o SHA-256 do candidato. A redução `Rᵢ` interpreta os oito primeiros dígitos hexadecimais, soma a posição `i` e usa o resto da divisão por 216 como índice no domínio. O alfabeto define a ordem de enumeração, de `aaa` a `fff`.

O arquivo guarda os parâmetros e os pares de início e fim, como `aaa<TAB>bee`. O alfabeto aceita letras e dígitos ASCII sem repetição. O domínio aceita até 4.096 candidatos e cada cadeia tem de 1 a 64 passos. Ao receber o hash de `edd`, a consulta testa posições possíveis, chega a um fim indexado e reconstrói as cadeias associadas. Ela confirma o resultado comparando o digest completo. Na consulta de `fdc`, as cadeias de `aac` e `abe` terminam ambas em `abe`. Só a segunda contém `fdc`.

#### Gerar uma vez e consultar em novos processos

O processo de geração termina depois de publicar o arquivo. Cada comando de consulta abaixo abre o arquivo gerado e relata, em milissegundos, o carregamento e a busca com o índice já em memória.

```bash
table="$demo_dir/demo.rt"
"$cli" --generate-table "$table" --table-charset abcdef \
  --table-length 3 --chain-length 6 --chain-count 32
wc -c < "$table"

"$cli" --rainbow "$table" --hash c2b449cb522a1a684cc5f446cace6944e2cd30d5cdc0d96c2e1c03443a81b432
"$cli" --rainbow "$table" --hash 01eb9c15769d6c2cf67d6fc8b1b0f6fe013e5aea01058d11d086d618a9409f57
"$cli" --rainbow "$table" --hash d35347e8c099e212638d1ac6d5982a7fb3fa0f6507c093a2b8d7a37f8f12aaaf
```

#### Resultado medido

Build Release no Linux com GCC 14.2, CMake 3.31.6 e ccache 4.11.2. Os 47 testes passaram. A geração até a gravação levou **1,776 ms** e publicou um arquivo de **355 bytes**. Cada linha abaixo corresponde a um novo processo.

| Alvo | Saída | Código | Carregamento (ms) | Consulta (ms) |
| --- | --- | ---: | ---: | ---: |
| `edd` | `edd` | 0 | 0,104 | 1,628 |
| `fdc` | `fdc` | 0 | 0,082 | 2,890 |
| `afd` (dentro do domínio) | `NOT FOUND` | 1 | 0,098 | 1,560 |

Um digest inválido, uma tabela incompatível ou uma falha de leitura ou gravação retorna 2, com a causa indicada em stderr.

#### Medir a cobertura

A CLI recuperou **120 de 216 candidatos (55,6%)**. O script abaixo consulta todos os hashes do domínio e confere o texto recuperado em cada acerto. Ele encerra com erro se algum resultado for inesperado ou se a contagem divergir de 120.

```bash
python3 - "$cli" "$table" <<'PYTHON'
from hashlib import sha256
from itertools import product
from subprocess import run
from sys import argv

cli, table = argv[1:]
covered = 0
for letters in product("abcdef", repeat=3):
    candidate = "".join(letters)
    digest = sha256(candidate.encode("ascii")).hexdigest()
    result = run([cli, "--rainbow", table, "--hash", digest],
                 capture_output=True, text=True)
    if result.returncode == 0 and result.stdout.strip() == candidate:
        covered += 1
    elif result.returncode != 1 or result.stdout.strip() != "NOT FOUND":
        raise SystemExit(f"{candidate}: código {result.returncode} {result.stdout} {result.stderr}")
print(f"{covered}/216 ({covered / 216:.1%})")
if covered != 120:
    raise SystemExit("Cobertura inesperada")
PYTHON
```

A geração faz 192 passos de hash e redução e guarda 32 pares de pontos. O custo dessa pré-computação é pago uma vez e reaproveitado nas consultas. A consulta calcula os possíveis fins e refaz as cadeias apontadas pelo índice. Cadeias mais longas podem reduzir o número de pares necessários para uma cobertura semelhante, mas aumentam o trabalho de reconstrução. Cadeias que passam pelos mesmos candidatos reduzem a cobertura efetiva.

Com salt, o digest depende do candidato e do salt. Um salt diferente muda as transições das cadeias, então a tabela de SHA-256 sem salt não pode ser reaproveitada para o alvo saltado. Uma tabela construída para um salt também perde a utilidade quando o salt muda.
