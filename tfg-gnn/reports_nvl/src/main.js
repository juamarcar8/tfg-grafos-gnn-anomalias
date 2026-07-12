import { NVL } from '@neo4j-nvl/base'
import {
  ClickInteraction,
  DragNodeInteraction,
  HoverInteraction,
  PanInteraction,
  ZoomInteraction
} from '@neo4j-nvl/interaction-handlers'
import './styles.css'

const VIEW_ORDER = [
  'topology_full.json',
  'topology_zones_only.json',
  'topology_dmz.json',
  'topology_intranet.json',
  'topology_internet.json',
  'communications_full.json',
  'communications_dmz.json',
  'communications_intranet.json',
  'communications_internet.json',
  'top_anomalous_ips.json',
  'top_anomalous_windows.json'
]

const VIEW_LABELS = {
  'topology_full.json': 'Topología completa',
  'topology_zones_only.json': 'Solo zonas',
  'topology_dmz.json': 'DMZ',
  'topology_intranet.json': 'INTRANET',
  'topology_internet.json': 'INTERNET EXTERNO',
  'communications_full.json': 'Comunicaciones activas',
  'communications_dmz.json': 'Comunicaciones DMZ',
  'communications_intranet.json': 'Comunicaciones INTRANET',
  'communications_internet.json': 'Comunicaciones INTERNET',
  'top_anomalous_ips.json': 'Top IPs anómalas',
  'top_anomalous_windows.json': 'Top ventanas anómalas'
}

const state = {
  index: null,
  currentFile: null,
  currentGraph: null,
  nvl: null,
  handlers: [],
  graphBundle: window.NVL_GRAPHS || null,
  topLimit: 25,
  anomalousOnly: false,
  showRelationshipLabels: false,
  showRelationshipScores: false,
  detailsCollapsed: false
}

document.querySelector('#app').innerHTML = `
  <main class="app">
    <header class="header">
      <div class="title-block">
        <span>FOX / Neo4j NVL</span>
        <h1 id="graphTitle">Cargando...</h1>
        <p id="graphDescription"></p>
      </div>
      <div class="metrics">
        <span><strong id="nodeCount">0</strong> nodos</span>
        <span><strong id="relCount">0</strong> relaciones</span>
      </div>
    </header>

    <nav id="viewList" class="view-tabs"></nav>

    <section class="toolbar">
      <div class="tool-group">
        <button id="fitBtn" type="button">Ajustar</button>
        <button id="resetBtn" type="button">Reset layout</button>
        <button id="zoomInBtn" type="button">Zoom +</button>
        <button id="zoomOutBtn" type="button">Zoom -</button>
        <button id="centerBtn" type="button">Centrar</button>
        <button id="downloadBtn" type="button">PNG</button>
      </div>
      <div class="tool-group">
        <label class="toggle">
          <input id="anomalyOnlyToggle" type="checkbox" />
          Solo anomalías
        </label>
        <label class="toggle">
          <input id="relationshipLabelsToggle" type="checkbox" />
          Mostrar etiquetas de relaciones
        </label>
        <label class="toggle">
          <input id="relationshipScoresToggle" type="checkbox" />
          Mostrar score máximo
        </label>
        <label>
          Top
          <select id="topLimitSelect">
            <option value="25" selected>25</option>
            <option value="50">50</option>
            <option value="100">100</option>
          </select>
        </label>
        <button id="detailsToggle" type="button">Ocultar detalle</button>
      </div>
    </section>

    <section class="main-area">
      <section class="graph-panel">
        <div id="graphFrame" class="graph-frame"></div>
        <div id="emptyGraph" class="empty-graph hidden">Esta vista contiene tabla, no grafo.</div>
        <div id="hoverLabel" class="hover-label hidden"></div>
      </section>
      <aside id="detailsAside" class="details">
        <h2>Detalle</h2>
        <div id="detailsPanel" class="details-panel">Haz click en un nodo o relación.</div>
      </aside>
    </section>

    <section id="tablesPanel" class="tables-panel"></section>
  </main>
`

const elements = {
  viewList: document.querySelector('#viewList'),
  title: document.querySelector('#graphTitle'),
  description: document.querySelector('#graphDescription'),
  nodeCount: document.querySelector('#nodeCount'),
  relCount: document.querySelector('#relCount'),
  frame: document.querySelector('#graphFrame'),
  mainArea: document.querySelector('.main-area'),
  empty: document.querySelector('#emptyGraph'),
  detailsAside: document.querySelector('#detailsAside'),
  details: document.querySelector('#detailsPanel'),
  tables: document.querySelector('#tablesPanel'),
  hoverLabel: document.querySelector('#hoverLabel'),
  fitBtn: document.querySelector('#fitBtn'),
  resetBtn: document.querySelector('#resetBtn'),
  zoomInBtn: document.querySelector('#zoomInBtn'),
  zoomOutBtn: document.querySelector('#zoomOutBtn'),
  centerBtn: document.querySelector('#centerBtn'),
  downloadBtn: document.querySelector('#downloadBtn'),
  detailsToggle: document.querySelector('#detailsToggle'),
  anomalyOnlyToggle: document.querySelector('#anomalyOnlyToggle'),
  relationshipLabelsToggle: document.querySelector('#relationshipLabelsToggle'),
  relationshipScoresToggle: document.querySelector('#relationshipScoresToggle'),
  topLimitSelect: document.querySelector('#topLimitSelect')
}

async function loadIndex() {
  if (state.graphBundle?.index?.graphs) {
    state.index = state.graphBundle.index
  } else {
    const response = await fetch('./graphs/index.json')
    if (!response.ok) throw new Error('No se pudo cargar public/graphs/index.json')
    state.index = await response.json()
  }
  renderViewList()
  wireControls()
  const first = VIEW_ORDER.find((file) => state.index.graphs.some((graph) => graph.file === file)) || state.index.graphs[0]?.file
  if (first) await loadGraph(first)
}

function renderViewList() {
  const available = new Set(state.index.graphs.map((graph) => graph.file))
  elements.viewList.innerHTML = VIEW_ORDER.filter((file) => available.has(file))
    .map((file) => `<button type="button" data-view="${file}">${VIEW_LABELS[file] || file}</button>`)
    .join('')
  elements.viewList.querySelectorAll('button').forEach((button) => {
    button.addEventListener('click', () => loadGraph(button.dataset.view))
  })
}

function wireControls() {
  elements.fitBtn.addEventListener('click', fitGraph)
  elements.resetBtn.addEventListener('click', () => renderGraph(state.currentGraph))
  elements.zoomInBtn.addEventListener('click', () => zoomBy(1.18))
  elements.zoomOutBtn.addEventListener('click', () => zoomBy(0.84))
  elements.centerBtn.addEventListener('click', () => state.nvl?.setPan(0, 0))
  elements.downloadBtn.addEventListener('click', downloadPng)
  elements.detailsToggle.addEventListener('click', toggleDetails)
  elements.anomalyOnlyToggle.addEventListener('change', (evt) => {
    state.anomalousOnly = evt.target.checked
    renderGraph(state.currentGraph)
  })
  elements.relationshipLabelsToggle.addEventListener('change', (evt) => {
    state.showRelationshipLabels = evt.target.checked
    renderGraph(state.currentGraph)
  })
  elements.relationshipScoresToggle.addEventListener('change', (evt) => {
    state.showRelationshipScores = evt.target.checked
    renderGraph(state.currentGraph)
  })
  elements.topLimitSelect.addEventListener('change', (evt) => {
    state.topLimit = Number(evt.target.value)
    renderGraph(state.currentGraph)
  })
}

async function loadGraph(file) {
  let graph = state.graphBundle?.graphs?.[file]
  if (!graph) {
    const response = await fetch(`./graphs/${file}`)
    if (!response.ok) throw new Error(`No se pudo cargar ${file}`)
    graph = await response.json()
  }
  state.currentFile = file
  state.currentGraph = graph
  elements.viewList.querySelectorAll('button').forEach((button) => {
    button.classList.toggle('active', button.dataset.view === file)
  })
  const isCommunication = file.startsWith('communications_')
  elements.anomalyOnlyToggle.disabled = !isCommunication
  elements.relationshipLabelsToggle.disabled = !isCommunication
  elements.relationshipScoresToggle.disabled = !isCommunication
  elements.topLimitSelect.disabled = !isCommunication
  renderGraph(graph)
}

function renderGraph(graph) {
  if (!graph) return
  const filtered = filteredGraph(graph)
  elements.title.textContent = graph.title || 'Vista sin título'
  elements.description.textContent = graph.description || ''
  elements.nodeCount.textContent = filtered.nodes.length
  elements.relCount.textContent = filtered.relationships.length
  elements.details.textContent = 'Haz click en un nodo o relación.'
  renderTables(filtered.tables || {})
  destroyNvl()
  elements.frame.innerHTML = ''

  const nodes = filtered.nodes.map(toNvlNode)
  const relationships = filtered.relationships.map(toNvlRelationship)
  const hasGraph = nodes.length > 0 || relationships.length > 0
  elements.empty.classList.toggle('hidden', hasGraph)
  elements.frame.classList.toggle('hidden', !hasGraph)
  if (!hasGraph) return

  state.nvl = new NVL(
    elements.frame,
    nodes,
    relationships,
    {
      layout: 'free',
      renderer: 'canvas',
      initialZoom: 0.44,
      minZoom: 0.03,
      maxZoom: 6,
      allowDynamicMinZoom: true,
      disableWebGL: true
    },
    {
      onInitialization: () => requestAnimationFrame(fitGraph),
      onLayoutDone: () => requestAnimationFrame(fitGraph)
    }
  )
  installInteractions()
}

function destroyNvl() {
  state.handlers.forEach((handler) => {
    try {
      handler.destroy()
    } catch (_) {
      // Ignore cleanup races while switching views.
    }
  })
  state.handlers = []
  if (state.nvl) {
    state.nvl.destroy()
    state.nvl = null
  }
}

function installInteractions() {
  if (!state.nvl) return
  const drag = new DragNodeInteraction(state.nvl)
  const pan = new PanInteraction(state.nvl)
  const zoom = new ZoomInteraction(state.nvl)
  const click = new ClickInteraction(state.nvl, { selectOnClick: true })
  const hover = new HoverInteraction(state.nvl, { drawShadowOnHover: true })

  click.updateCallback('onNodeClick', (node) => renderDetails({ kind: 'node', data: node }))
  click.updateCallback('onRelationshipClick', (relationship) => renderDetails({ kind: 'relationship', data: relationship }))
  click.updateCallback('onCanvasClick', () => {
    elements.details.textContent = 'Haz click en un nodo o relación.'
  })
  hover.updateCallback('onHover', (element, _hits, event) => renderHover(element, event))
  drag.updateCallback('onDragEnd', () => {
    elements.hoverLabel.classList.add('hidden')
  })

  state.handlers = [drag, pan, zoom, click, hover]
}

function filteredGraph(graph) {
  const nodes = graph.nodes || []
  const relationships = graph.relationships || []
  const isCommunication = state.currentFile?.startsWith('communications_')
  if (!isCommunication) return { ...graph, nodes, relationships }

  const filteredRelationships = relationships
    .filter((rel) => !state.anomalousOnly || Number(rel.properties?.anomalyRelations || 0) > 0)
    .sort((a, b) => Number(b.properties?.totalBytes || 0) - Number(a.properties?.totalBytes || 0))
    .slice(0, state.topLimit)
    .map((rel, index) => ({ ...rel, displayRank: index + 1 }))
  const visibleIds = new Set()
  filteredRelationships.forEach((rel) => {
    visibleIds.add(rel.from)
    visibleIds.add(rel.to)
  })
  const filteredNodes = nodes.filter((node) => visibleIds.has(node.id))
  const filteredTables = filterCommunicationTables(graph.tables || {}, filteredRelationships)
  return { ...graph, nodes: filteredNodes, relationships: filteredRelationships, tables: filteredTables }
}

function filterCommunicationTables(tables, relationships) {
  if (!tables.communications) return tables
  const allowed = new Set()
  relationships.forEach((rel) => {
    allowed.add(`${rel.from}->${rel.to}`)
    const props = rel.properties || {}
    if (props.sourceIp && props.destinationIp) {
      allowed.add(`${props.sourceIp}->${props.destinationIp}`)
    }
  })
  const rows = (tables.communications.rows || [])
    .filter((row) => allowed.has(`${row.srcIp}->${row.dstIp}`) || allowed.has(`endpoint:${row.srcIp}->${assetIdFromRow(row)}`))
    .slice(0, state.topLimit)
  return {
    ...tables,
    communications: { ...tables.communications, rows }
  }
}

function assetIdFromRow(row) {
  const dst = row.dstIp || ''
  const node = (state.currentGraph?.nodes || []).find((candidate) => candidate.properties?.ip === dst && candidate.type === 'TopoAsset')
  return node?.id || dst
}

function toNvlNode(node) {
  const baseCaption = node.caption || node.label || node.id
  const ip = String(node.properties?.ip || '')
  const caption = node.type === 'TopoAsset' && ip && !String(baseCaption).includes(ip)
    ? `${baseCaption}\n${ip}`
    : baseCaption
  return {
    id: node.id,
    caption,
    color: node.color || '#93c5fd',
    size: node.size || 48,
    x: Number(node.x || 0),
    y: Number(node.y || 0),
    pinned: false,
    properties: node.properties || {},
    raw: node
  }
}

function toNvlRelationship(rel) {
  const props = rel.properties || {}
  const isCommunication = rel.type === 'COMMUNICATES_WITH'
  const caption = isCommunication
    ? communicationCaption(rel, props)
    : rel.caption || rel.label || ''
  return {
    id: rel.id,
    from: rel.from,
    to: rel.to,
    type: rel.type,
    caption,
    color: rel.color || '#64748b',
    width: Number(rel.width || 2),
    captionSize: isCommunication ? 5 : 9,
    properties: props,
    raw: rel
  }
}

function communicationCaption(rel, props) {
  if (state.showRelationshipScores) return formatScoreCaption(props.maxScore)
  if (state.showRelationshipLabels && Number(rel.displayRank || 999) <= 5) {
    return rel.shortCaption || props.shortCaption || ''
  }
  return ''
}

function formatScoreCaption(score) {
  const value = Number(score)
  if (!Number.isFinite(value)) return ''
  return value.toFixed(2)
}

function renderDetails(target) {
  const data = target.data?.raw || target.data
  const props = data.properties || {}
  const title = target.kind === 'node'
    ? data.caption || data.label || data.id
    : data.type === 'COMMUNICATES_WITH'
      ? props.fullCaption || props.shortCaption || 'Comunicación'
      : data.caption || data.type || data.id
  elements.details.innerHTML = `
    <section class="detail-heading">
      <span>${escapeHtml(target.kind === 'node' ? 'Nodo' : 'Relación')}</span>
      <strong>${escapeHtml(title)}</strong>
    </section>
    <dl>
      ${detailRow('Tipo', data.type || (target.kind === 'node' ? 'Nodo' : 'Relación'))}
      ${detailRow('ID', data.id)}
      ${detailRow('Origen', data.from)}
      ${detailRow('Destino', data.to)}
      ${preferredRows(props)}
      ${Object.entries(props)
        .filter(([key]) => !preferredKeys.has(key))
        .map(([key, value]) => detailRow(key, formatValue(value)))
        .join('')}
    </dl>
  `
}

const preferredKeys = new Set([
  'name',
  'display',
  'caption',
  'shortCaption',
  'fullCaption',
  'ip',
  'ipType',
  'knownName',
  'isKnownAsset',
  'cidr',
  'zone',
  'description',
  'type',
  'bytesHuman',
  'totalBytes',
  'totalFlows',
  'activeWindows',
  'portSummary',
  'shortPortSummary',
  'topPorts',
  'anomalyRelations',
  'maxScore',
  'riskLevel',
  'sourceIp',
  'destinationIp',
  'destinationName'
])

function preferredRows(props) {
  const order = [
    ['name', 'Nombre'],
    ['display', 'Display'],
    ['shortCaption', 'Etiqueta corta'],
    ['fullCaption', 'Etiqueta completa'],
    ['ip', 'IP'],
    ['ipType', 'Tipo de IP'],
    ['knownName', 'Nombre conocido'],
    ['isKnownAsset', 'Activo conocido'],
    ['cidr', 'Subred'],
    ['zone', 'Zona'],
    ['description', 'Descripción'],
    ['type', 'Tipo lógico'],
    ['bytesHuman', 'Bytes'],
    ['totalBytes', 'Bytes totales'],
    ['totalFlows', 'Flows'],
    ['activeWindows', 'Ventanas activas'],
    ['portSummary', 'Puertos'],
    ['shortPortSummary', 'Puertos cortos'],
    ['topPorts', 'Top puertos'],
    ['anomalyRelations', 'Relaciones anómalas'],
    ['maxScore', 'Max score'],
    ['riskLevel', 'Riesgo'],
    ['sourceIp', 'IP origen'],
    ['destinationIp', 'IP destino'],
    ['destinationName', 'Destino conocido']
  ]
  return order.map(([key, label]) => detailRow(label, formatValue(props[key]))).join('')
}

function detailRow(label, value) {
  if (value === undefined || value === null || value === '') return ''
  return `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`
}

function renderHover(element, event) {
  if (!element) {
    elements.hoverLabel.classList.add('hidden')
    return
  }
  const data = element.raw || element
  elements.hoverLabel.textContent = data.caption || data.label || data.id || ''
  elements.hoverLabel.style.left = `${event.clientX + 14}px`
  elements.hoverLabel.style.top = `${event.clientY + 14}px`
  elements.hoverLabel.classList.remove('hidden')
}

function fitGraph() {
  if (!state.nvl) return
  const nodeIds = state.nvl.getNodes().map((node) => node.id)
  if (nodeIds.length) state.nvl.fit(nodeIds, { duration: 250 })
}

function zoomBy(factor) {
  if (!state.nvl) return
  const current = state.nvl.getScale()
  state.nvl.setZoom(Math.max(0.03, Math.min(6, current * factor)))
}

function downloadPng() {
  if (!state.nvl?.saveFullGraphToLargeFile) return
  state.nvl.saveFullGraphToLargeFile({
    filename: `${(state.currentFile || 'nvl_graph').replace('.json', '')}.png`,
    backgroundColor: '#101827'
  })
}

function toggleDetails() {
  state.detailsCollapsed = !state.detailsCollapsed
  elements.mainArea.classList.toggle('details-collapsed', state.detailsCollapsed)
  elements.detailsAside.classList.toggle('collapsed', state.detailsCollapsed)
  elements.detailsToggle.textContent = state.detailsCollapsed ? 'Mostrar detalle' : 'Ocultar detalle'
  requestAnimationFrame(fitGraph)
}

function renderTables(tables) {
  const entries = Object.entries(tables)
  if (!entries.length) {
    elements.tables.innerHTML = ''
    return
  }
  elements.tables.innerHTML = entries.map(([name, table]) => renderTable(name, table)).join('')
}

function renderTable(name, table) {
  const columns = table.columns || []
  const rows = table.rows || []
  if (!columns.length) return ''
  return `
    <article class="table-card">
      <h2>${escapeHtml(name)}</h2>
      <div class="table-wrap">
        <table>
          <thead><tr>${columns.map((col) => `<th>${escapeHtml(col)}</th>`).join('')}</tr></thead>
          <tbody>
            ${rows.map((row) => `<tr>${columns.map((col) => `<td>${escapeHtml(formatValue(row[col]))}</td>`).join('')}</tr>`).join('')}
          </tbody>
        </table>
      </div>
    </article>
  `
}

function formatValue(value) {
  if (value === null || value === undefined) return ''
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : value.toFixed(4)
  if (Array.isArray(value) || typeof value === 'object') return JSON.stringify(value, null, 2)
  return String(value)
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;')
}

loadIndex().catch((error) => {
  elements.title.textContent = 'Error cargando informe NVL'
  elements.description.textContent = error.message
  console.error(error)
})
