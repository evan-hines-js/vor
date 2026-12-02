'use strict';
// The state icons: round little objects in the mascot's palette, drawn from
// the shapes in index.html. Each always comes with plain words, as its name
// and tooltip or as a visible label beside it. Only live states move, and
// nothing moves for people who ask for less motion.
const iconShapes = {
  deleted: {shape: 'grave', box: '0 0 120 120', label: 'deleted', glow: true},
  conflict: {shape: 'two-versions', box: '0 0 120 120', label: 'two versions'},
  new: {shape: 'heart', box: '0 0 120 120', label: 'new since you last looked'},
};
const svgNamespace = 'http://www.w3.org/2000/svg';
// The parts that move sit outside the shared shapes, so styles reach them.
function drawIcon(node, kind) {
  const {shape, box, glow} = iconShapes[kind];
  const svg = document.createElementNS(svgNamespace, 'svg');
  svg.setAttribute('viewBox', box);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  if (glow) {
    const halo = document.createElementNS(svgNamespace, 'ellipse');
    for (const [name, value] of Object.entries({cx: 60, cy: 66, rx: 50, ry: 46, fill: 'url(#red-glow)', class: 'i-glow'})) halo.setAttribute(name, value);
    svg.append(halo);
  }
  const body = document.createElementNS(svgNamespace, 'g');
  body.setAttribute('class', 'i-body');
  const use = document.createElementNS(svgNamespace, 'use');
  use.setAttribute('href', `#${shape}`);
  body.append(use);
  svg.append(body);
  node.replaceChildren(svg);
  node.className = `state-icon ${kind}`;
  node.dataset.state = kind;
}
// An icon for `kind`, named by its label unless `label` says otherwise, or
// left unnamed (`label: null`) when the words beside it already say it.
function stateIcon(kind, {label = iconShapes[kind].label, still = false} = {}) {
  const node = element('span');
  drawIcon(node, kind);
  if (still) node.classList.add('still');
  if (label === null) node.setAttribute('aria-hidden', 'true');
  else {
    node.setAttribute('role', 'img');
    node.setAttribute('aria-label', label);
    node.title = label;
  }
  return node;
}
