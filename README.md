# Blue Sky Keys

Painel estatico de keys assinadas (Ed25519).

- Site: https://szbradley9.github.io/blue-sky-keys/
- Login: senha definida no painel; a chave privada Ed25519 fica cifrada em `app.js` (AES-256-GCM, chave derivada da senha por PBKDF2-SHA256).
- Keys no formato `BSK1-...`, geradas no navegador e validadas offline no app com a chave publica embutida, sem servidor.
- A lista de keys emitidas fica no `localStorage` do navegador; use "Baixar lista" / "Importar" para backup.
- Cada key pode receber um Dono ao ser criada; a coluna Dono da tabela permite editar depois. O nome fica na lista/backup local e nao altera a key nem a validacao no app.
- Keys antigas (`BSK-...`, sem assinatura) dependem de um servidor local para validar.
