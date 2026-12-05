// Artex block explorer: a static single-page app over Ethereum-style JSON-RPC.
'use strict';

(function () {
  const L = window.ArtexLib;
  const { esc, qty, fmtInt, fmtCoin, fmtGwei, short } = L;

  const DEFAULT_RPC = 'http://127.0.0.1:8545';
  const COIN_SYMBOL = 'ARTEX';
  const LATEST_COUNT = 20;
  const REFRESH_MS = 3000;
  const STORAGE_KEY = 'artex.explorer.rpc';

  const app = document.getElementById('app');
  const statusBar = document.getElementById('status');
  const rpcInput = document.getElementById('rpc-url');

  // ------------------------------------------------------------ settings ---

  function loadRpcUrl() {
    const fromQuery = new URLSearchParams(location.search).get('rpc');
    if (fromQuery) return fromQuery;
    try {
      return localStorage.getItem(STORAGE_KEY) || DEFAULT_RPC;
    } catch {
      return DEFAULT_RPC;
    }
  }

  let rpcUrl = loadRpcUrl();
  rpcInput.value = rpcUrl;

  document.getElementById('rpc-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const url = rpcInput.value.trim() || DEFAULT_RPC;
    rpcUrl = url;
    rpcInput.value = url;
    try {
      localStorage.setItem(STORAGE_KEY, url);
    } catch {
      /* storage unavailable (file://, private mode): keep it for this tab only */
    }
    blockCache.clear();
    route();
  });

  // ----------------------------------------------------------------- RPC ---

  let rpcId = 0;

  class RpcError extends Error {
    constructor(message, code) {
      super(message);
      this.code = code;
    }
  }

  async function rpc(method, params = []) {
    let res;
    try {
      res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
      });
    } catch (e) {
      throw new RpcError(`нет связи с узлом ${rpcUrl} (${e.message}); проверьте адрес и CORS`, -1);
    }
    let body;
    try {
      body = await res.json();
    } catch {
      throw new RpcError(`узел вернул не JSON (HTTP ${res.status})`, -2);
    }
    if (body.error) throw new RpcError(body.error.message || 'ошибка RPC', body.error.code);
    return body.result;
  }

  /** Like rpc(), but reports failure instead of throwing (for optional methods). */
  async function tryRpc(method, params) {
    try {
      return { ok: true, value: await rpc(method, params) };
    } catch (e) {
      return { ok: false, error: e };
    }
  }

  const blockCache = new Map();

  async function getBlock(numberOrHash, full) {
    const byHash = L.isHash(String(numberOrHash));
    const key = `${numberOrHash}:${full ? 1 : 0}`;
    if (!byHash && blockCache.has(key)) return blockCache.get(key);
    const block = byHash
      ? await rpc('eth_getBlockByHash', [numberOrHash, !!full])
      : await rpc('eth_getBlockByNumber', [`0x${BigInt(numberOrHash).toString(16)}`, !!full]);
    if (block && !byHash) {
      blockCache.set(key, block);
      if (blockCache.size > 300) blockCache.delete(blockCache.keys().next().value);
    }
    return block;
  }

  // -------------------------------------------------------------- render ---

  const blockHref = (n) => `#/block/${encodeURIComponent(String(n))}`;
  const txHref = (h) => `#/tx/${encodeURIComponent(h)}`;
  const addrHref = (a) => `#/address/${encodeURIComponent(a)}`;

  function blockLink(numberHex) {
    const n = qty(numberHex);
    return n === null ? '—' : `<a href="${blockHref(n)}">${fmtInt(n)}</a>`;
  }

  function txLink(hash, full) {
    if (!L.isHash(hash)) return '—';
    return `<a class="mono" href="${txHref(hash)}" title="${esc(hash)}">${esc(full ? hash : short(hash))}</a>`;
  }

  function addrLink(addr, full) {
    if (!L.isAddress(addr)) return '—';
    const label = L.addressLabel(addr);
    const text = full ? addr : short(addr);
    return (
      `<a class="mono" href="${addrHref(addr)}" title="${esc(addr)}">${esc(text)}</a>` +
      (label ? ` <span class="tag">${esc(label)}</span>` : '')
    );
  }

  function coin(wei) {
    return wei === null ? '—' : `${fmtCoin(wei)} ${COIN_SYMBOL}`;
  }

  function gwei(wei) {
    return wei === null ? '—' : `${fmtGwei(wei)} gwei`;
  }

  function badge(ok, yes, no) {
    return ok === null || ok === undefined
      ? '<span class="badge muted">неизвестно</span>'
      : ok
        ? `<span class="badge ok">${esc(yes)}</span>`
        : `<span class="badge no">${esc(no)}</span>`;
  }

  function time(block) {
    const ms = L.blockTimeMs(block);
    if (ms === null) return '—';
    return `${esc(new Date(ms).toLocaleString('ru-RU'))} <span class="muted">(${esc(L.fmtAgo(ms))})</span>`;
  }

  /** A definition list from [label, html] rows; rows with null html are skipped. */
  function details(rows) {
    return (
      '<dl class="details">' +
      rows
        .filter(([, v]) => v !== null && v !== undefined)
        .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
        .join('') +
      '</dl>'
    );
  }

  function hexBox(hex) {
    if (typeof hex !== 'string' || hex === '0x') return '<span class="muted">пусто</span>';
    return `<div class="hexbox mono">${esc(hex)}</div>`;
  }

  function showError(err) {
    statusBar.textContent = err ? `Ошибка: ${err.message || err}` : '';
    statusBar.hidden = !err;
  }

  function notFound(what) {
    return `<section class="card"><h2>Не найдено</h2><p>${esc(what)}</p><p><a href="#/">← К последним блокам</a></p></section>`;
  }

  // --------------------------------------------------------------- views ---

  let refreshTimer = null;
  let renderToken = 0;

  async function viewHome(token) {
    const [chainId, latest, gasPrice] = await Promise.all([
      tryRpc('eth_chainId'),
      rpc('eth_blockNumber'),
      tryRpc('eth_gasPrice'),
    ]);
    const head = qty(latest);
    const numbers = [];
    for (let i = 0n; i < BigInt(LATEST_COUNT) && head !== null && head - i >= 0n; i++) {
      numbers.push(head - i);
    }
    const blocks = await Promise.all(numbers.map((n) => getBlock(n, false).catch(() => null)));
    if (token !== renderToken) return;

    const rows = blocks
      .filter(Boolean)
      .map((b) => {
        const txCount = Array.isArray(b.transactions) ? b.transactions.length : 0;
        const used = qty(b.gasUsed);
        const limit = qty(b.gasLimit);
        const pct = used !== null && limit ? Number((used * 1000n) / limit) / 10 : null;
        return `<tr>
          <td>${blockLink(b.number)}</td>
          <td><a class="mono" href="${blockHref(qty(b.number))}" title="${esc(b.hash)}">${esc(short(b.hash))}</a></td>
          <td>${esc(L.fmtAgo(L.blockTimeMs(b)))}</td>
          <td class="num">${fmtInt(txCount)}</td>
          <td class="num">${fmtInt(used)}${pct === null ? '' : ` <span class="muted">(${String(pct).replace('.', ',')}%)</span>`}</td>
          <td>${addrLink(b.miner ?? b.proposer)}</td>
        </tr>`;
      })
      .join('');

    app.innerHTML = `
      <section class="stats">
        <div class="stat"><span>Сеть (chain id)</span><b>${chainId.ok ? fmtInt(qty(chainId.value)) : '—'}</b></div>
        <div class="stat"><span>Последний блок</span><b>${head === null ? '—' : fmtInt(head)}</b></div>
        <div class="stat"><span>Цена газа</span><b>${gasPrice.ok ? esc(gwei(qty(gasPrice.value))) : '—'}</b></div>
        <div class="stat"><span>Подписи</span><b>ML-DSA-65</b></div>
      </section>
      <section class="card">
        <div class="card-head">
          <h2>Последние блоки</h2>
          <span class="muted live">обновление каждые ${REFRESH_MS / 1000} с</span>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Блок</th><th>Хеш</th><th>Время</th><th class="num">Транзакций</th><th class="num">Газ</th><th>Предложил</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="6" class="muted">Блоков пока нет</td></tr>'}</tbody>
        </table></div>
      </section>`;
  }

  async function viewBlock(token, id) {
    if (!L.isBlockNumber(id) && !L.isHash(id)) {
      app.innerHTML = notFound(`Некорректный номер или хеш блока: ${id}`);
      return;
    }
    const block = await getBlock(id, true);
    if (token !== renderToken) return;
    if (!block) {
      app.innerHTML = notFound(`Блок ${id} не найден`);
      return;
    }
    const n = qty(block.number);
    const txs = Array.isArray(block.transactions) ? block.transactions : [];
    const txRows = txs
      .map((tx) => {
        if (typeof tx === 'string') return `<tr><td colspan="5">${txLink(tx)}</td></tr>`;
        const type = qty(tx.type);
        return `<tr>
          <td>${txLink(tx.hash)}</td>
          <td>${addrLink(tx.from)}</td>
          <td>${tx.to ? addrLink(tx.to) : '<span class="tag">создание контракта</span>'}</td>
          <td class="num">${esc(coin(qty(tx.value)))}</td>
          <td>${type === null ? '—' : `<span class="tag ${type === 0x50n ? 'pq' : ''}">0x${type.toString(16)}</span>`}</td>
        </tr>`;
      })
      .join('');

    const used = qty(block.gasUsed);
    const limit = qty(block.gasLimit);
    app.innerHTML = `
      <section class="card">
        <div class="card-head">
          <h2>Блок ${fmtInt(n)}</h2>
          <nav class="pager">
            ${n !== null && n > 0n ? `<a href="${blockHref(n - 1n)}">← ${fmtInt(n - 1n)}</a>` : ''}
            ${n !== null ? `<a href="${blockHref(n + 1n)}">${fmtInt(n + 1n)} →</a>` : ''}
          </nav>
        </div>
        ${details([
          ['Высота', fmtInt(n)],
          ['Хеш', `<span class="mono">${esc(block.hash)}</span>`],
          ['Родительский блок', n !== null && n > 0n ? `<a class="mono" href="${blockHref(n - 1n)}">${esc(block.parentHash)}</a>` : `<span class="mono">${esc(block.parentHash)}</span>`],
          ['Время', time(block)],
          ['Предложил (валидатор)', addrLink(block.miner ?? block.proposer, true)],
          ['Транзакций', fmtInt(txs.length)],
          ['Газ использован', `${fmtInt(used)} из ${fmtInt(limit)}`],
          ['Базовая комиссия', qty(block.baseFeePerGas) === null ? null : esc(gwei(qty(block.baseFeePerGas)))],
          ['Размер', qty(block.size) === null ? null : `${fmtInt(qty(block.size))} байт`],
          ['Корень состояния', `<span class="mono">${esc(block.stateRoot ?? '—')}</span>`],
          ['Корень транзакций', `<span class="mono">${esc(block.transactionsRoot ?? '—')}</span>`],
          ['Корень квитанций', `<span class="mono">${esc(block.receiptsRoot ?? '—')}</span>`],
          ['Хеш набора валидаторов', block.validatorsHash ? `<span class="mono">${esc(block.validatorsHash)}</span>` : null],
        ])}
      </section>
      <section class="card">
        <h2>Транзакции</h2>
        <div class="table-wrap"><table>
          <thead><tr><th>Хеш</th><th>Отправитель</th><th>Получатель</th><th class="num">Сумма</th><th>Тип</th></tr></thead>
          <tbody>${txRows || '<tr><td colspan="5" class="muted">В блоке нет транзакций</td></tr>'}</tbody>
        </table></div>
      </section>`;
  }

  /** Signature and key facts: from the raw envelope if the node serves it, else from tx fields. */
  async function pqInfo(tx) {
    const raw = await tryRpc('eth_getRawTransactionByHash', [tx.hash]);
    if (raw.ok && typeof raw.value === 'string') {
      try {
        return { source: 'raw', ...L.parseEnvelope(raw.value) };
      } catch (e) {
        return { source: 'error', error: e.message };
      }
    }
    // Fallback: fields some nodes add to the transaction object.
    const pk = tx.publicKey ?? tx.public_key ?? undefined;
    const sig = tx.signature ?? undefined;
    if (pk === undefined && sig === undefined) return { source: 'none' };
    return {
      source: 'fields',
      publicKeyAttached: pk === undefined ? null : typeof pk === 'string' && pk !== '0x' && pk !== '',
      publicKeyLength: typeof pk === 'string' ? L.hexByteLength(pk) : null,
      signatureLength: typeof sig === 'string' ? L.hexByteLength(sig) : null,
      size: null,
    };
  }

  async function viewTx(token, hash) {
    if (!L.isHash(hash)) {
      app.innerHTML = notFound(`Некорректный хеш транзакции: ${hash}`);
      return;
    }
    const [tx, receipt] = await Promise.all([
      rpc('eth_getTransactionByHash', [hash]),
      tryRpc('eth_getTransactionReceipt', [hash]),
    ]);
    if (token !== renderToken) return;
    if (!tx) {
      app.innerHTML = notFound(`Транзакция ${hash} не найдена`);
      return;
    }
    const r = receipt.ok ? receipt.value : null;
    const pq = await pqInfo(tx);
    if (token !== renderToken) return;

    const type = qty(tx.type);
    const isPq = type === 0x50n;
    const typeHtml =
      type === null
        ? '—'
        : `<span class="tag ${isPq ? 'pq' : ''}">0x${type.toString(16)}</span> ${isPq ? 'постквантовая транзакция (ML-DSA-65)' : 'не постквантовая'}`;

    let sigHtml;
    if (pq.signatureLength) {
      const expected = pq.signatureLength === L.SIGNATURE_LENGTH;
      sigHtml = `${fmtInt(pq.signatureLength)} байт ${expected ? '<span class="muted">(ML-DSA-65; у ECDSA — 65)</span>' : '<span class="badge no">неожиданный размер</span>'}`;
    } else if (isPq) {
      sigHtml = `${fmtInt(L.SIGNATURE_LENGTH)} байт <span class="muted">(ML-DSA-65, по протоколу)</span>`;
    } else {
      sigHtml = '—';
    }

    let keyHtml;
    if (pq.source === 'raw' || pq.source === 'fields') {
      keyHtml =
        pq.publicKeyAttached === false
          ? '<span class="badge muted">нет — ключ уже зарегистрирован</span>'
          : badge(pq.publicKeyAttached, 'да — первая транзакция аккаунта', '');
      if (pq.publicKeyAttached && pq.publicKeyLength) {
        keyHtml += ` <span class="muted">${fmtInt(pq.publicKeyLength)} байт</span>`;
      }
    } else if (pq.source === 'error') {
      keyHtml = `<span class="badge no">не удалось разобрать: ${esc(pq.error)}</span>`;
    } else {
      keyHtml = `${badge(null)} <span class="muted">узел не отдаёт сырую транзакцию (eth_getRawTransactionByHash)</span>`;
    }

    const status = r ? qty(r.status) : null;
    const statusHtml = !r
      ? '<span class="badge muted">в ожидании</span>'
      : status === 1n
        ? '<span class="badge ok">успешно</span>'
        : '<span class="badge no">ошибка (revert)</span>';

    const input = typeof tx.input === 'string' ? tx.input : tx.data;
    // Init code of a deployment has no method selector.
    const selector = tx.to && typeof input === 'string' && input.length >= 10 ? input.slice(0, 10) : null;

    app.innerHTML = `
      <section class="card">
        <h2>Транзакция</h2>
        ${details([
          ['Хеш', `<span class="mono">${esc(tx.hash)}</span>`],
          ['Статус', statusHtml],
          ['Тип', typeHtml],
          ['Блок', tx.blockNumber ? blockLink(tx.blockNumber) : '<span class="muted">ещё не в блоке</span>'],
          ['Отправитель', addrLink(tx.from, true)],
          [tx.to ? 'Получатель' : 'Создан контракт', tx.to ? addrLink(tx.to, true) : r && r.contractAddress ? addrLink(r.contractAddress, true) : '<span class="tag">создание контракта</span>'],
          ['Сумма', esc(coin(qty(tx.value)))],
          ['Nonce', fmtInt(qty(tx.nonce))],
          ['Лимит газа', fmtInt(qty(tx.gas))],
          ['Газ использован', r ? fmtInt(qty(r.gasUsed)) : null],
          ['Фактическая цена газа', r && qty(r.effectiveGasPrice) !== null ? esc(gwei(qty(r.effectiveGasPrice))) : null],
          ['Комиссия', r && qty(r.effectiveGasPrice) !== null && qty(r.gasUsed) !== null ? esc(coin(qty(r.effectiveGasPrice) * qty(r.gasUsed))) : null],
          ['Макс. комиссия за газ', qty(tx.maxFeePerGas) === null ? null : esc(gwei(qty(tx.maxFeePerGas)))],
          ['Макс. чаевые за газ', qty(tx.maxPriorityFeePerGas) === null ? null : esc(gwei(qty(tx.maxPriorityFeePerGas)))],
          ['Chain id', qty(tx.chainId) === null ? null : fmtInt(qty(tx.chainId))],
        ])}
      </section>
      <section class="card">
        <h2>Постквантовая подпись</h2>
        ${details([
          ['Алгоритм', isPq ? 'ML-DSA-65 (NIST FIPS 204), домен <span class="mono">ARTEX-TX-v1</span>' : '—'],
          ['Размер подписи', sigHtml],
          ['Публичный ключ приложен', keyHtml],
          ['Размер транзакции', pq.size ? `${fmtInt(pq.size)} байт` : null],
        ])}
      </section>
      <section class="card">
        <h2>Данные</h2>
        ${details([
          ['Селектор метода', selector ? `<span class="mono">${esc(selector)}</span>` : null],
          [tx.to ? 'Размер' : 'Размер кода инициализации', `${fmtInt(L.hexByteLength(input))} байт`],
          ['События (логи)', r && Array.isArray(r.logs) ? fmtInt(r.logs.length) : null],
        ])}
        ${L.hexByteLength(input) > 0 ? hexBox(input) : ''}
      </section>`;
  }

  async function viewAddress(token, addr) {
    if (!L.isAddress(addr)) {
      app.innerHTML = notFound(`Некорректный адрес: ${addr}`);
      return;
    }
    const [balance, nonce, code, key] = await Promise.all([
      rpc('eth_getBalance', [addr, 'latest']),
      rpc('eth_getTransactionCount', [addr, 'latest']),
      rpc('eth_getCode', [addr, 'latest']),
      tryRpc('artex_getPublicKey', [addr]),
    ]);
    if (token !== renderToken) return;

    const codeLen = L.hexByteLength(code);
    let keyHtml;
    if (key.ok) {
      const registered = typeof key.value === 'string' && key.value !== '0x';
      keyHtml = registered ? badge(true, 'да', '') : '<span class="badge muted">нет</span>';
      keyHtml += registered
        ? ` <span class="muted">${fmtInt(L.hexByteLength(key.value))} байт, ML-DSA-65</span>`
        : ' <span class="muted">ключ будет приложен к первой транзакции</span>';
    } else {
      keyHtml = `${badge(null)} <span class="muted">${esc(key.error.code === -32601 ? 'узел не поддерживает artex_getPublicKey' : key.error.message)}</span>`;
    }
    const label = L.addressLabel(addr);

    app.innerHTML = `
      <section class="card">
        <h2>Адрес ${label ? `<span class="tag">${esc(label)}</span>` : ''}</h2>
        <p class="mono addr">${esc(addr)}</p>
        ${details([
          ['Баланс', `<b>${esc(coin(qty(balance)))}</b>`],
          ['Nonce (отправлено транзакций)', fmtInt(qty(nonce))],
          ['Код (контракт)', codeLen > 0 ? `${badge(true, 'да', '')} <span class="muted">${fmtInt(codeLen)} байт</span>` : '<span class="badge muted">нет — обычный аккаунт</span>'],
          ['Зарегистрирован PQ-ключ', keyHtml],
        ])}
        ${key.ok && typeof key.value === 'string' && key.value !== '0x' ? `<details><summary>Публичный ключ ML-DSA-65</summary>${hexBox(key.value)}</details>` : ''}
      </section>`;
  }

  async function search(raw) {
    const q = L.classifyQuery(raw);
    if (!q) {
      showError(new Error('введите номер блока, хеш (0x + 64 символа) или адрес (0x + 40 символов)'));
      return;
    }
    if (q.kind === 'block') location.hash = blockHref(q.value);
    else if (q.kind === 'address') location.hash = addrHref(q.value);
    else {
      // A 32-byte hash: transaction first, then block.
      try {
        const tx = await rpc('eth_getTransactionByHash', [q.value]);
        if (tx) {
          location.hash = txHref(q.value);
          return;
        }
        const block = await rpc('eth_getBlockByHash', [q.value, false]);
        if (block) {
          location.hash = blockHref(q.value);
          return;
        }
        showError(new Error(`ничего не найдено по хешу ${q.value}`));
      } catch (e) {
        showError(e);
      }
    }
  }

  document.getElementById('search').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const input = document.getElementById('search-input');
    search(input.value);
  });

  // -------------------------------------------------------------- router ---

  async function route() {
    const token = ++renderToken;
    clearInterval(refreshTimer);
    refreshTimer = null;
    showError(null);
    const [, page, arg] = (location.hash || '#/').split('/');
    const param = decodeURIComponent(arg || '');
    const isHome = page !== 'block' && page !== 'tx' && page !== 'address';
    if (!isHome || !app.querySelector('.stats')) {
      app.innerHTML = '<p class="muted loading">Загрузка…</p>';
    }
    try {
      if (page === 'block') await viewBlock(token, param);
      else if (page === 'tx') await viewTx(token, param);
      else if (page === 'address') await viewAddress(token, param.toLowerCase());
      else {
        // Keep polling even if the node is down right now: it may come back.
        refreshTimer = setInterval(() => {
          viewHome(token).then(
            () => token === renderToken && showError(null),
            (e) => token === renderToken && showError(e),
          );
        }, REFRESH_MS);
        await viewHome(token);
      }
    } catch (e) {
      if (token !== renderToken) return;
      showError(e);
      if (!isHome || !app.querySelector('.stats')) {
        app.innerHTML = notFound('Не удалось получить данные от узла.');
      }
    }
  }

  window.addEventListener('hashchange', route);
  route();
})();
