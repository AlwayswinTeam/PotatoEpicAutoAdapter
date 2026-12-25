/*
 * PotatoEpicAutoAdapter — Dynamic JS auto-adapter for PotatoEpic HTTP signing & SHA-256.
 * Copyright (C) 2026 AlwayswinTeam
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 */

import { parse } from 'acorn';

const ALLOWED_GLOBALS = new Set([
  'self',
  'window',
  'globalThis',
  'Math',
  'String',
  'Array',
  'Number',
  'Object',
  'Boolean',
  'Uint8Array',
  'Int32Array',
  'Uint32Array',
  'RegExp',
  'Error',
  'TypeError',
  'RangeError',
  'Promise',
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite',
  'undefined',
  'NaN',
  'Infinity',
  'arguments',
]);

const id = (node) => (node?.type === 'Identifier' ? node.name : null);
const member = (node, object, name) =>
  node?.type === 'MemberExpression' && !node.computed && id(node.object) === object && id(node.property) === name;

function walk(node, visit, ancestors = []) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walk(item, visit, ancestors);
    return;
  }
  if (typeof node.type !== 'string') return;
  if (visit(node, ancestors) === false) return;
  const next = [...ancestors, node];
  for (const value of Object.values(node)) {
    if (value && typeof value === 'object') walk(value, visit, next);
  }
}

function collectPatternNames(pattern, out = new Set()) {
  if (!pattern) return out;
  if (pattern.type === 'Identifier') out.add(pattern.name);
  else if (pattern.type === 'RestElement') collectPatternNames(pattern.argument, out);
  else if (pattern.type === 'AssignmentPattern') collectPatternNames(pattern.left, out);
  else if (pattern.type === 'ArrayPattern') {
    for (const el of pattern.elements) collectPatternNames(el, out);
  } else if (pattern.type === 'ObjectPattern') {
    for (const prop of pattern.properties) collectPatternNames(prop.value ?? prop.argument, out);
  }
  return out;
}

/**
 * Index lexical bindings and safety constraints across the parsed bundle AST.
 */
function buildScopeIndex(tree) {
  const parents = new WeakMap();
  const declarations = new WeakMap();
  const nodes = [];

  function index(node, parent = null) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) index(item, parent);
      return;
    }
    if (typeof node.type !== 'string') return;
    parents.set(node, parent);
    nodes.push(node);
    for (const value of Object.values(node)) {
      if (value && typeof value === 'object') index(value, node);
    }
  }
  index(tree);

  function declared(scope) {
    if (declarations.has(scope)) return declarations.get(scope);
    const result = new Map();
    const registerPattern = (pattern, binding) => {
      for (const name of collectPatternNames(pattern)) result.set(name, binding);
    };
    const registerStatement = (stmt) => {
      if (stmt?.type === 'VariableDeclaration') {
        for (const entry of stmt.declarations) {
          registerPattern(entry.id, {
            kind: stmt.kind,
            node: entry.init,
            declarator: entry,
            statement: stmt,
            scope,
            immutable: stmt.kind === 'const' && entry.id.type === 'Identifier',
            isFunctionDecl: false,
          });
        }
      } else if (stmt?.type === 'FunctionDeclaration' || stmt?.type === 'ClassDeclaration') {
        registerPattern(stmt.id, {
          kind: stmt.type === 'FunctionDeclaration' ? 'function' : 'class',
          node: stmt,
          declarator: stmt,
          statement: stmt,
          scope,
          immutable: stmt.type === 'FunctionDeclaration',
          isFunctionDecl: stmt.type === 'FunctionDeclaration',
        });
      }
    };

    if (scope.type === 'Program' || scope.type === 'BlockStatement') {
      for (const stmt of scope.body) registerStatement(stmt);
    }
    if (/Function/.test(scope.type)) {
      if (scope.id) {
        result.set(scope.id.name, {
          kind: 'function',
          node: scope,
          declarator: scope,
          statement: scope,
          scope,
          immutable: false,
          isFunctionDecl: scope.type === 'FunctionDeclaration',
        });
      }
      for (const param of scope.params) {
        registerPattern(param, { kind: 'param', node: null, scope, immutable: false, isFunctionDecl: false });
      }
    }
    if (scope.type === 'CatchClause') {
      registerPattern(scope.param, { kind: 'catch', node: null, scope, immutable: false, isFunctionDecl: false });
    }
    if (scope.type === 'ForStatement') registerStatement(scope.init);
    if (scope.type === 'ForOfStatement' || scope.type === 'ForInStatement') registerStatement(scope.left);

    declarations.set(scope, result);
    return result;
  }

  function resolve(identifier) {
    if (identifier?.type !== 'Identifier') return null;
    for (let scope = parents.get(identifier); scope; scope = parents.get(scope)) {
      const found = declared(scope).get(identifier.name);
      if (found) return found;
    }
    return null;
  }

  function resolveInScope(name, startScope) {
    for (let scope = startScope; scope; scope = parents.get(scope)) {
      const found = declared(scope).get(name);
      if (found) return found;
    }
    return null;
  }

  // Detect any mutation or aliasing/escaping of immutable ObjectExpression helper tables.
  const unsafeTables = new Set();
  const resolveTable = (node) => {
    const found = resolve(node);
    return found?.immutable && found.node?.type === 'ObjectExpression' ? found : null;
  };
  for (const node of nodes) {
    const mutated =
      node.type === 'AssignmentExpression'
        ? node.left
        : node.type === 'UpdateExpression'
          ? node.argument
          : node.type === 'UnaryExpression' && node.operator === 'delete'
            ? node.argument
            : null;
    if (mutated?.type === 'MemberExpression') {
      const found = resolveTable(mutated.object);
      if (found) unsafeTables.add(found);
    }
    if (mutated?.type === 'Identifier') {
      const found = resolve(mutated);
      if (found?.node?.type === 'ObjectExpression') unsafeTables.add(found);
    }
    const escaped =
      node.type === 'VariableDeclarator'
        ? [node.init]
        : node.type === 'AssignmentExpression'
          ? [node.right]
          : node.type === 'CallExpression' || node.type === 'NewExpression'
            ? node.arguments
            : node.type === 'ReturnStatement'
              ? [node.argument]
              : [];
    for (const value of escaped) {
      const found = resolveTable(value);
      if (found) unsafeTables.add(found);
    }
  }

  return { parents, declared, resolve, resolveInScope, unsafeTables };
}

/**
 * Inspect an AST subtree for free identifier references and specific helper-table property accesses.
 */
function collectFreeReferences(rootNode, scopeIndex) {
  const freeBindings = new Set();
  const tableProps = new Map(); // binding -> Set<string>
  const unknownIdentifiers = new Set();

  function visit(node, parent = null, key = '', localShadow = new Set()) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item, parent, key, localShadow);
      return;
    }
    if (typeof node.type !== 'string') return;

    // Skip non-reference identifier positions.
    if (node.type === 'Identifier') {
      if (parent?.type === 'MemberExpression' && key === 'property' && !parent.computed) return;
      if (parent?.type === 'Property' && key === 'key' && !parent.computed) return;
      if (parent?.type === 'VariableDeclarator' && key === 'id') return;
      if ((parent?.type === 'FunctionDeclaration' || parent?.type === 'FunctionExpression') && (key === 'id' || key === 'params')) return;
      if (parent?.type === 'ArrowFunctionExpression' && key === 'params') return;
      if (parent?.type === 'CatchClause' && key === 'param') return;
      if (parent?.type === 'LabeledStatement' || parent?.type === 'BreakStatement' || parent?.type === 'ContinueStatement') return;

      if (localShadow.has(node.name) || ALLOWED_GLOBALS.has(node.name)) return;
      const binding = scopeIndex.resolve(node);
      if (!binding) {
        unknownIdentifiers.add(node.name);
        return;
      }
      // If binding is declared inside rootNode itself, ignore.
      if (binding.declarator && binding.declarator.start >= rootNode.start && binding.declarator.end <= rootNode.end) return;

      if (binding.immutable && binding.node?.type === 'ObjectExpression') {
        if (parent?.type === 'MemberExpression' && key === 'object' && !parent.computed && parent.property.type === 'Identifier') {
          let props = tableProps.get(binding);
          if (!props) {
            props = new Set();
            tableProps.set(binding, props);
          }
          props.add(parent.property.name);
        } else {
          // Whole table referenced without static property access -> treat as unsafe/full reference
          freeBindings.add(binding);
        }
        return;
      }
      freeBindings.add(binding);
      return;
    }

    // Track locally declared bindings inside nested functions/blocks so we don't confuse shadowed names.
    if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') {
      const inner = new Set(localShadow);
      if (node.id) inner.add(node.id.name);
      for (const param of node.params) collectPatternNames(param, inner);
      if (node.body.type === 'BlockStatement') {
        for (const stmt of node.body.body) {
          if (stmt.type === 'VariableDeclaration') {
            for (const d of stmt.declarations) collectPatternNames(d.id, inner);
          } else if (stmt.type === 'FunctionDeclaration' && stmt.id) {
            inner.add(stmt.id.name);
          }
        }
      }
      visit(node.body, node, 'body', inner);
      return;
    }

    if (node.type === 'BlockStatement' && node !== rootNode) {
      const inner = new Set(localShadow);
      for (const stmt of node.body) {
        if (stmt.type === 'VariableDeclaration') {
          for (const d of stmt.declarations) collectPatternNames(d.id, inner);
        } else if (stmt.type === 'FunctionDeclaration' && stmt.id) {
          inner.add(stmt.id.name);
        }
      }
      for (const stmt of node.body) visit(stmt, node, 'body', inner);
      return;
    }

    if (node.type === 'ForStatement' || node.type === 'ForOfStatement' || node.type === 'ForInStatement') {
      const inner = new Set(localShadow);
      const init = node.init ?? node.left;
      if (init?.type === 'VariableDeclaration') {
        for (const d of init.declarations) collectPatternNames(d.id, inner);
      }
      for (const [k, v] of Object.entries(node)) {
        if (v && typeof v === 'object') visit(v, node, k, inner);
      }
      return;
    }

    if (node.type === 'CatchClause') {
      const inner = new Set(localShadow);
      collectPatternNames(node.param, inner);
      visit(node.body, node, 'body', inner);
      return;
    }

    for (const [k, v] of Object.entries(node)) {
      if (v && typeof v === 'object') visit(v, node, k, localShadow);
    }
  }

  visit(rootNode);
  return { freeBindings, tableProps, unknownIdentifiers };
}

function containsAwait(node) {
  let found = false;
  walk(node, (item) => {
    if (found) return false;
    if (item !== node && /Function/.test(item.type)) return false;
    if (item.type === 'AwaitExpression') {
      found = true;
      return false;
    }
  });
  return found;
}

function isPureHelperProperty(prop) {
  if (prop.type !== 'Property' || prop.computed || prop.kind !== 'init') return false;
  const v = prop.value;
  if (v.type === 'Literal') return ['string', 'number', 'boolean'].includes(typeof v.value);
  if (v.type === 'MemberExpression' && !v.computed && !v.optional) return true;
  if (v.type === 'FunctionExpression' || v.type === 'ArrowFunctionExpression') {
    return !v.async && !v.generator;
  }
  return false;
}

function isPureReferencedHelperValue(v, scopeIndex) {
  if (v.type === 'Literal') return ['string', 'number', 'boolean'].includes(typeof v.value);
  if (v.type === 'MemberExpression' && !v.computed && !v.optional) return true;
  if (v.type !== 'FunctionExpression' && v.type !== 'ArrowFunctionExpression') return false;
  if (v.async || v.generator) return false;
  if (!v.params.every((p) => p.type === 'Identifier')) return false;
  const names = v.params.map((p) => p.name);
  let expr = v.body;
  if (expr.type === 'BlockStatement') {
    if (expr.body.length !== 1 || expr.body[0].type !== 'ReturnStatement') return false;
    expr = expr.body[0].argument;
  }
  if (!expr) return false;
  if ((expr.type === 'BinaryExpression' || expr.type === 'LogicalExpression') && names.length === 2) {
    return id(expr.left) === names[0] && id(expr.right) === names[1];
  }
  if (expr.type === 'UnaryExpression' && expr.operator !== 'delete' && names.length === 1) {
    return id(expr.argument) === names[0];
  }
  if (expr.type === 'CallExpression') {
    if (expr.callee.type === 'Identifier' && names.length >= 1 && expr.callee.name === names[0]) {
      return (
        expr.arguments.length === names.length - 1 &&
        expr.arguments.every((arg, i) => id(arg) === names[i + 1])
      );
    }
    if (expr.callee.type === 'MemberExpression' && !expr.callee.computed && !expr.callee.optional) {
      const tbl = scopeIndex.resolve(expr.callee.object);
      if (!tbl?.immutable || tbl.node?.type !== 'ObjectExpression') return false;
      return (
        expr.arguments.length === names.length &&
        expr.arguments.every((arg, i) => id(arg) === names[i])
      );
    }
  }
  return false;
}

/**
 * Extract the static POTATO_VER build version string from index.html scripts.
 */
export function extractBuildVersionFromHtml(html) {
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const values = new Set();
  let match;
  while ((match = scriptRegex.exec(html)) !== null) {
    const attrs = match[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const code = match[2] || '';
    let tree;
    try {
      tree = parse(code, { ecmaVersion: 'latest' });
    } catch {
      continue;
    }
    walk(tree, (node) => {
      if (/Function|Class/.test(node.type)) return false;
      if (
        node.type === 'AssignmentExpression' &&
        node.operator === '=' &&
        ['self', 'window', 'globalThis'].some((name) => member(node.left, name, 'POTATO_VER'))
      ) {
        if (node.right.type !== 'Literal' || typeof node.right.value !== 'string' || !node.right.value) {
          throw new Error('POTATO_VER must be a nonempty static string');
        }
        values.add(node.right.value);
      }
    });
  }
  if (values.size !== 1) {
    throw new Error(values.size ? 'Ambiguous POTATO_VER declarations' : 'Missing static POTATO_VER declaration');
  }
  return [...values][0];
}

/**
 * Check whether js/account.js defines the opsgUrl HTTP signing wrapper.
 */
export function hasAccountSigningWrapper(accountSource) {
  let found = false;
  walk(parse(accountSource, { ecmaVersion: 'latest' }), (node) => {
    if (node.type === 'FunctionDeclaration' && id(node.id) === 'opsgUrl') {
      found = true;
      return false;
    }
  });
  return found;
}

/**
 * Locate the HTTP signing kernel inside mods/xzguns/bundle.js and slice ONLY the
 * minimal immutable dependency graph needed to execute sha256, bytesOf, pmSign,
 * and self.__opsg in an isolated VM sandbox.
 */
export function sliceSigningCode(bundleSource) {
  const tree = parse(bundleSource, { ecmaVersion: 'latest' });
  const scopeIndex = buildScopeIndex(tree);

  const functions = [];
  const exportedAnchors = new Map(); // FunctionDeclaration -> { exportNode, exportStatement, buildVarName }

  walk(tree, (node, ancestors) => {
    if (node.type === 'AssignmentExpression' && member(node.left, 'self', '__opsg') && node.right.type === 'ObjectExpression') {
      const props = new Map(
        node.right.properties.filter((p) => p.type === 'Property').map((p) => [id(p.key) || p.key?.value, p.value]),
      );
      const sign = props.get('sign');
      const vProp = props.get('v');
      if (sign?.type === 'ArrowFunctionExpression' && sign.body.type === 'CallExpression' && id(sign.body.callee)) {
        const target = scopeIndex.resolve(sign.body.callee)?.node;
        if (target?.type !== 'FunctionDeclaration') throw new Error('Unsupported signer declaration');
        // Find the minimal enclosing logical guard (so comma-chained unrelated calls are never included).
        let exportExpr = node;
        for (let i = ancestors.length - 1; i >= 0; i--) {
          if (ancestors[i].type === 'LogicalExpression') exportExpr = ancestors[i];
          else if (ancestors[i].type !== 'ParenthesizedExpression') break;
        }
        // Verify export wrapper shape: (a, b) => pmSign(a + "|" + b)
        let validExportShape = false;
        if (sign.params.length === 2 && sign.body.arguments.length === 1) {
          const arg = sign.body.arguments[0];
          validExportShape =
            arg.type === 'BinaryExpression' &&
            arg.operator === '+' &&
            id(arg.right) === id(sign.params[1]) &&
            arg.left.type === 'BinaryExpression' &&
            arg.left.operator === '+' &&
            id(arg.left.left) === id(sign.params[0]) &&
            arg.left.right.type === 'Literal' &&
            arg.left.right.value === '|';
        }
        exportedAnchors.set(target, {
          exportNode: node,
          exportExpr,
          buildVarName: id(vProp),
          validExportShape,
        });
      }
    }
    if (node.type === 'FunctionDeclaration') {
      const enclosingScope = [...ancestors].reverse().find((a) => a.type === 'BlockStatement' || a.type === 'Program');
      functions.push({ node, scope: enclosingScope });
    }
  });

  // Fallback detector for pre-HTTP or renamed builds without self.__opsg:
  // matches an async function referencing HMAC pads 92 & 54 and block size 64.
  const looksLikePmSign = (fnNode) => {
    if (!fnNode.async || fnNode.body.body.length < 5 || fnNode.body.body.length > 12) return false;
    if (fnNode.body.body[0].type !== 'IfStatement' || fnNode.body.body[1].type !== 'VariableDeclaration') return false;
    let has92 = false;
    let has54 = false;
    let has64 = false;
    walk(fnNode, (item) => {
      if (item.type === 'Literal') {
        if (item.value === 92) has92 = true;
        else if (item.value === 54) has54 = true;
        else if (item.value === 64) has64 = true;
      }
    });
    return has92 && has54 && has64;
  };

  const candidates = functions.filter(
    ({ node }) => id(node.id) === 'pmSign' || exportedAnchors.has(node) || looksLikePmSign(node),
  );
  if (!candidates.length) return null;
  if (candidates.length !== 1) throw new Error('Ambiguous pmSign declarations');

  const { node: pmSignNode, scope: pmScope } = candidates[0];
  const anchor = exportedAnchors.get(pmSignNode) ?? null;

  // Validate pmSign structure and discover buildVar, keyVar, bytesOf, sha256 bindings.
  if (!pmSignNode.async || pmSignNode.body.body.length < 4) {
    throw new Error('Unsupported pmSign function structure');
  }

  // Extract buildVar, keyVar, bytesOf, sha256 from pmSign body and enclosing scope.
  const scopeBindings = scopeIndex.declared(pmScope);
  const pmRefs = collectFreeReferences(pmSignNode, scopeIndex);
  if (pmRefs.unknownIdentifiers.size > 0) {
    throw new Error(`Unresolved identifiers in pmSign: ${[...pmRefs.unknownIdentifiers].join(', ')}`);
  }

  // Classify each direct non-table binding referenced by pmSign.
  let buildBinding = null;
  let keyBinding = null;
  let bytesOfBinding = null;
  let sha256Binding = null;

  const isPotatoVerExpr = (expr) => {
    if (!expr) return false;
    let readsPotatoVer = false;
    walk(expr, (item) => {
      if (member(item, 'self', 'POTATO_VER')) readsPotatoVer = true;
    });
    return readsPotatoVer;
  };

  for (const binding of pmRefs.freeBindings) {
    if (binding.scope !== pmScope) continue;
    if (!binding.immutable) throw new Error('Signing inputs must be immutable declarations');
    const init = binding.node;
    if (binding.isFunctionDecl) {
      // Check if it looks like SHA-256 (contains 1779033703 or 64) vs bytesOf (charCodeAt)
      let hasCharCodeAt = false;
      walk(init, (item) => {
        if (item.type === 'MemberExpression' && !item.computed && id(item.property) === 'charCodeAt') hasCharCodeAt = true;
      });
      if (hasCharCodeAt) bytesOfBinding = binding;
      else sha256Binding = binding;
    } else if (init?.type === 'ArrowFunctionExpression' || init?.type === 'FunctionExpression') {
      let hasCharCodeAt = false;
      walk(init, (item) => {
        if (item.type === 'MemberExpression' && !item.computed && id(item.property) === 'charCodeAt') hasCharCodeAt = true;
      });
      if (hasCharCodeAt) bytesOfBinding = binding;
      else sha256Binding = binding;
    } else if (isPotatoVerExpr(init)) {
      if (buildBinding && buildBinding !== binding) throw new Error('Ambiguous POTATO_VER binding');
      buildBinding = binding;
    } else {
      if (keyBinding && keyBinding !== binding) throw new Error('Ambiguous buildKey binding');
      keyBinding = binding;
    }
  }

  if (!buildBinding) throw new Error('Signer build is not sourced from self.POTATO_VER');
  if (!keyBinding) throw new Error('Missing immutable buildKey binding');
  if (!bytesOfBinding) throw new Error('Missing immutable bytesOf binding');
  if (!sha256Binding) throw new Error('Missing immutable sha256 binding');

  // Verify buildBinding actually reads self.POTATO_VER with string typeof guard.
  const buildExpr = buildBinding.node;
  if (buildExpr?.type !== 'ConditionalExpression' || !member(buildExpr.consequent, 'self', 'POTATO_VER') || buildExpr.alternate?.value !== '') {
    throw new Error('Signer build is not sourced from self.POTATO_VER');
  }

  // Verify keyBinding has no side-effectful calls to unknown functions (only literals, binary +, or immutable helper table calls/reads).
  const validateKeyExpr = (expr) => {
    walk(expr, (item) => {
      if (item.type === 'CallExpression') {
        if (item.callee.type !== 'MemberExpression' || item.callee.computed) {
          throw new Error('Signing key is not a static string');
        }
        const tbl = scopeIndex.resolve(item.callee.object);
        if (!tbl || !tbl.immutable || tbl.node?.type !== 'ObjectExpression') {
          throw new Error('Signing key is not a static string');
        }
      }
    });
  };
  validateKeyExpr(keyBinding.node);

  // Transitive dependency slicing across all required bindings and helper table properties.
  const includedBindings = new Set([buildBinding, keyBinding, bytesOfBinding, sha256Binding]);
  const includedTableProps = new Map(); // binding -> Set<propName>
  const pendingBindings = [buildBinding, keyBinding, bytesOfBinding, sha256Binding];
  const pendingTableProps = []; // Array<[binding, propName]>

  const enqueueTableProps = (tablePropMap) => {
    for (const [tblBinding, props] of tablePropMap.entries()) {
      if (scopeIndex.unsafeTables.has(tblBinding)) {
        throw new Error('Signing helper table is mutable or escapes its scope');
      }
      let set = includedTableProps.get(tblBinding);
      if (!set) {
        set = new Set();
        includedTableProps.set(tblBinding, set);
      }
      for (const propName of props) {
        if (!set.has(propName)) {
          set.add(propName);
          pendingTableProps.push([tblBinding, propName]);
        }
      }
    }
  };

  enqueueTableProps(pmRefs.tableProps);

  // Process anchor export guard references as well (if present).
  if (anchor?.exportNode) {
    const expRefs = collectFreeReferences(anchor.exportExpr ?? anchor.exportNode, scopeIndex);
    if (expRefs.unknownIdentifiers.size > 0) {
      throw new Error(`Unresolved identifiers in __opsg export: ${[...expRefs.unknownIdentifiers].join(', ')}`);
    }
    enqueueTableProps(expRefs.tableProps);
  }

  while (pendingBindings.length > 0 || pendingTableProps.length > 0) {
    while (pendingBindings.length > 0) {
      const b = pendingBindings.pop();
      const targetNode = b.isFunctionDecl ? b.node : b.declarator;
      const refs = collectFreeReferences(targetNode, scopeIndex);
      if (refs.unknownIdentifiers.size > 0) {
        throw new Error(`Unresolved identifiers in signing dependency: ${[...refs.unknownIdentifiers].join(', ')}`);
      }
      enqueueTableProps(refs.tableProps);
      for (const dep of refs.freeBindings) {
        if (dep.node === pmSignNode) continue;
        if (dep.immutable && dep.node?.type === 'ObjectExpression') {
          throw new Error('Signing helper table is mutable or escapes its scope');
        }
        if (!dep.immutable) throw new Error('Signing dependency must be immutable');
        if (!includedBindings.has(dep)) {
          includedBindings.add(dep);
          pendingBindings.push(dep);
        }
      }
    }

    while (pendingTableProps.length > 0) {
      const [tblBinding, propName] = pendingTableProps.pop();
      if (scopeIndex.unsafeTables.has(tblBinding)) {
        throw new Error('Signing helper table is mutable or escapes its scope');
      }
      const props = tblBinding.node.properties;
      if (props.some((p) => !isPureHelperProperty(p))) {
        throw new Error('Unsupported signing helper table');
      }
      const matches = props.filter((p) => (id(p.key) ?? p.key.value) === propName);
      if (matches.length !== 1) {
        throw new Error(`Missing or ambiguous signing helper property: ${propName}`);
      }
      const propValue = matches[0].value;
      if (!isPureReferencedHelperValue(propValue, scopeIndex)) {
        throw new Error(`Unsupported signing helper property: ${propName}`);
      }
      const refs = collectFreeReferences(propValue, scopeIndex);
      if (refs.unknownIdentifiers.size > 0) {
        throw new Error(`Unresolved identifiers in helper property ${propName}: ${[...refs.unknownIdentifiers].join(', ')}`);
      }
      enqueueTableProps(refs.tableProps);
      for (const dep of refs.freeBindings) {
        if (!dep.immutable) throw new Error('Helper dependency must be immutable');
        if (dep.node?.type === 'ObjectExpression') {
          throw new Error('Signing helper table is mutable or escapes its scope');
        }
        if (!includedBindings.has(dep)) {
          includedBindings.add(dep);
          pendingBindings.push(dep);
        }
      }
    }
  }

  // Order helper tables by source start offset so outer tables (e.g. `t`) appear before inner tables (e.g. `e`).
  const orderedTables = [...includedTableProps.entries()].sort((a, b) => a[0].declarator.start - b[0].declarator.start);

  const lines = [];
  let slicedPropertyCount = 0;

  for (const [tblBinding, propNames] of orderedTables) {
    const tblName = tblBinding.declarator.id.name;
    const entries = [];
    for (const p of tblBinding.node.properties) {
      const keyName = id(p.key) ?? p.key.value;
      if (propNames.has(keyName)) {
        entries.push(bundleSource.slice(p.start, p.end));
        slicedPropertyCount++;
      }
    }
    lines.push(`const ${tblName} = {\n  ${entries.join(',\n  ')}\n};`);
  }

  // Order non-table bindings by source start offset.
  const orderedBindings = [...includedBindings].sort((a, b) => a.declarator.start - b.declarator.start);
  for (const b of orderedBindings) {
    if (b.isFunctionDecl) {
      lines.push(bundleSource.slice(b.node.start, b.node.end));
    } else {
      lines.push(`const ${bundleSource.slice(b.declarator.start, b.declarator.end)};`);
    }
  }

  const pmSignSource = bundleSource.slice(pmSignNode.start, pmSignNode.end);
  const pmSignName = pmSignNode.id.name;
  const buildName = buildBinding.declarator.id.name;
  const keyName = keyBinding.declarator.id.name;
  const sha256Name = sha256Binding.isFunctionDecl ? sha256Binding.node.id.name : sha256Binding.declarator.id.name;
  const bytesOfName = bytesOfBinding.isFunctionDecl ? bytesOfBinding.node.id.name : bytesOfBinding.declarator.id.name;

  lines.push(pmSignSource);
  if (anchor?.exportNode) {
    const exportCode = `${bundleSource.slice((anchor.exportExpr ?? anchor.exportNode).start, (anchor.exportExpr ?? anchor.exportNode).end)};`;
    lines.push(exportCode);
  }

  const pmSignHasAwait = containsAwait(pmSignNode);
  const syncPmSignSource = pmSignHasAwait ? null : pmSignSource.replace(/^async\s+function\b/, 'function');

  const asyncCode =
    lines.join('\n') +
    `\n;globalThis.__POTATO_ADAPTER__ = {\n` +
    `  buildVersion: ${buildName},\n` +
    `  buildKey: ${keyName},\n` +
    `  sha256: ${sha256Name},\n` +
    `  bytesOf: ${bytesOfName},\n` +
    `  pmSign: ${pmSignName},\n` +
    `  opsg: self.__opsg ?? null,\n` +
    `};\n`;

  const syncLines = syncPmSignSource
    ? [
        ...lines.slice(0, lines.length - (anchor?.exportNode ? 2 : 1)),
        syncPmSignSource,
        ...(anchor?.exportNode ? [lines[lines.length - 1]] : []),
      ]
    : null;

  const syncCode = syncLines
    ? syncLines.join('\n') +
      `\n;globalThis.__POTATO_ADAPTER__ = {\n` +
      `  buildVersion: ${buildName},\n` +
      `  buildKey: ${keyName},\n` +
      `  sha256: ${sha256Name},\n` +
      `  bytesOf: ${bytesOfName},\n` +
      `  pmSign: ${pmSignName},\n` +
      `  opsg: self.__opsg ?? null,\n` +
      `};\n`
    : null;

  const exported = Boolean(anchor?.validExportShape && anchor.buildVarName === buildName);

  return {
    asyncCode,
    syncCode,
    pmSignHasAwait,
    exported,
    identifiers: {
      buildVersion: buildName,
      buildKey: keyName,
      sha256: sha256Name,
      bytesOf: bytesOfName,
      pmSign: pmSignName,
    },
    stats: {
      tables: orderedTables.length,
      helperProperties: slicedPropertyCount,
      bindings: orderedBindings.length,
      sliceBytes: Buffer.byteLength(asyncCode, 'utf8'),
    },
  };
}
