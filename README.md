# 📡 CoH3 Brasil — Radar de Lobby Ao Vivo (`coh3-br-lobby-radar`)

Monitoramento automático em tempo real dos jogadores brasileiros de **Company of Heroes 3** no Discord, executado 100% via **GitHub Actions** (Python stdlib + Pillow).

## Categorias do Painel
- **Veteranos:** contas principais monitoradas integralmente.
- **Players Monitorados:** jogadores acompanhados, emigrados e smurfs catalogados (com destaque `★` para ELO > 1300).
- **Outros Brasileiros:** jogadores brasileiros ativos no CoH3 (≤ 15 dias), com destaque para maior ELO e atividade.

## Funcionamento
- **Presença & Atividade:** consulta a Steam (XML público / Web API) e a API da Relic (incluindo detecção de jogadores invisíveis com partida recente).
- **Painel no Discord:** publica 4 mensagens atualizadas a cada 5 minutos (3 cards gráficos horizontais + lista de links Steam), removendo automaticamente o conjunto anterior.
- **Manutenção:** sincronização contínua via `radar_sync.yml`, descoberta diária da comunidade (`deep_br_discovery.yml`) e gerenciamento de base em `players_roster.json`.
