#!/usr/bin/env node
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). These lines bind every copy of
 * this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 * translation into any human or programming language, a rewording, a restructuring or a rewrite,
 * and anything an automated system - a machine-learning model, a code or text generator - produces
 * with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The page's script (views/OPNsense/Sflow/index.volt), run under node: taken out of the template as
 * OPNsense would compile it in English - each lang._('...') the English it stands for - and run against
 * os-configaudit's small stand-in of jQuery that builds elements and writes them out as HTML, with
 * stand-ins for OPNsense's own page functions (ajaxGet, ajaxCall, mapDataToFormUI, saveFormToEndpoint,
 * formatTokenizersUI) and for the timer.
 *
 * What is checked: the four cards before a reading, for each state of the agent - off, no collector,
 * not running, late, sending - with the collectors' counts and failures, the interfaces as chosen or
 * all and those not found, the last round and its error; the fifth card where os-xgs-npu is installed
 * and its Count hardware traffic on the interfaces is off, and not otherwise; the lines under the
 * cards - os-xgs-npu's or not, the interfaces sent under their index, those not found, the collectors
 * left out, a collector's error - every value written as text, so markup in one is shown and never run;
 * an answer that cannot be read; Apply, saved first, then the agent, the cards drawn from its answer and
 * read again a moment after.
 *
 *   node tools/test-page.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.dirname(__dirname);
const VOLT = path.join(ROOT, 'src/opnsense/mvc/app/views/OPNsense/Sflow/index.volt');

let failed = 0;
let checks = 0;

function check(name, got, want) {
    checks++;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failed++;
        console.log('FAIL ' + name + ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
    } else {
        console.log('ok   ' + name);
    }
}

/* --- the script, as the template compiles it in English --------------------------------------------- */

const volt = fs.readFileSync(VOLT, 'utf8');
let script = volt.split('<script>')[1].split('</script>')[0].replace(/\{#[\s\S]*?#\}/g, '');
const BS = String.fromCharCode(92);
/* Volt escapes what lang._() gives as HTML: an apostrophe comes out as &#039; - so does this */
script = script.replace(/\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}/g, function (all, text) {
    return text.split(BS + "'").join('&#039;').split('"').join('&quot;');
});
check('the script: no Volt left in it once compiled', script.indexOf('{{'), -1);

/* --- a small jQuery ---------------------------------------------------------------------------------- */

function escape(text) {
    return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function unescape(text) {
    return String(text).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'")
        .replace(/&amp;/g, '&');
}

class Node {
    constructor(tag, classes) {
        this.tag = tag;
        this.attrs = {};
        this.classes = classes ? classes.split(/\s+/).filter(Boolean) : [];
        this.children = [];
        this.raw = null;
        this.shown = true;
        this.props = {};
        this.handlers = {};
    }

    get text() {
        if (this.raw !== null) {
            /* a textarea's content is text, markup and all, as a browser parses it */
            return unescape(this.tag === 'textarea' ? this.raw : this.raw.split(/<[^>]*>/).join(''));
        }
        return this.children.map(c => (typeof c === 'string' ? c : c.text)).join('');
    }

    get inner() {
        if (this.raw !== null) {
            return this.raw;
        }
        return this.children.map(c => (typeof c === 'string' ? escape(c) : c.outer)).join('');
    }

    get outer() {
        let attrs = '';
        if (this.classes.length) {
            attrs += ' class="' + escape(this.classes.join(' ')) + '"';
        }
        for (const [k, v] of Object.entries(this.attrs)) {
            attrs += ' ' + k + '="' + escape(v) + '"';
        }
        return '<' + this.tag + attrs + '>' + this.inner + '</' + this.tag + '>';
    }
}

const byId = {};

function element(id) {
    return (byId[id] = byId[id] || new Node('div'));
}

function wrap(nodes) {
    const w = {
        nodes: nodes,
        addClass(c) {
            nodes.forEach(n => String(c).split(/\s+/).filter(Boolean).forEach(x => n.classes.includes(x) || n.classes.push(x)));
            return w;
        },
        removeClass(c) {
            nodes.forEach(n => (n.classes = n.classes.filter(x => !String(c).split(/\s+/).includes(x))));
            return w;
        },
        append(child) {
            nodes.forEach(n => {
                n.raw = null;
                (child && child.nodes ? child.nodes : [child]).forEach(c => n.children.push(c));
            });
            return w;
        },
        empty() {
            nodes.forEach(n => {
                n.children = [];
                n.raw = null;
            });
            return w;
        },
        text(value) {
            if (value === undefined) {
                return nodes.map(n => n.text).join('');
            }
            nodes.forEach(n => {
                n.raw = null;
                n.children = [String(value)];
            });
            return w;
        },
        html(value) {
            if (value === undefined) {
                return nodes.length ? nodes[0].inner : '';
            }
            nodes.forEach(n => {
                n.children = [];
                n.raw = String(value);
            });
            return w;
        },
        attr(name, value) {
            if (value === undefined) {
                return nodes.length ? nodes[0].attrs[name] : undefined;
            }
            nodes.forEach(n => (n.attrs[name] = String(value)));
            return w;
        },
        prop(name, value) {
            if (name === 'outerHTML') {
                return nodes.length ? nodes[0].outer : '';
            }
            if (value === undefined) {
                return nodes.length ? nodes[0].props[name] : undefined;
            }
            nodes.forEach(n => (n.props[name] = value));
            return w;
        },
        toggle(on) {
            nodes.forEach(n => (n.shown = !!on));
            return w;
        },
        show() {
            return w.toggle(true);
        },
        hide() {
            return w.toggle(false);
        },
        click(fn) {
            nodes.forEach(n => (n.handlers.click = fn));
            return w;
        },
        on(event, fn) {
            nodes.forEach(n => (n.handlers[event] = fn));
            return w;
        },
        tab() {
            return w;
        },
        selectpicker() {
            return w;
        },
        UIBootgrid(options) {
            nodes.forEach(n => (n.grid = options));
            return w;
        },
        bootgrid(what) {
            nodes.forEach(n => (n.reloads = (n.reloads || 0) + (what === 'reload' ? 1 : 0)));
            return w;
        }
    };
    return w;
}

let ready = null;

function $(what) {
    if (typeof what === 'function') {
        ready = what;
        return;
    }
    if (what && what.nodes) {
        return what;
    }
    if (what && what.tagName) {
        return wrap([what.node]);
    }
    if (what === document) {
        return {ready: fn => (ready = fn)};
    }
    const made = /^<(\w+)(?:\s+class="([^"]*)")?\s*\/?>$/.exec(String(what));
    if (made) {
        return wrap([new Node(made[1], made[2])]);
    }
    if (/^#[\w-]+$/.test(String(what))) {
        return wrap([element(String(what).slice(1))]);
    }
    return wrap([]);
}
$.each = function (list, fn) {
    if (Array.isArray(list)) {
        list.forEach((v, i) => fn(i, v));
    } else {
        Object.keys(list || {}).forEach(k => fn(k, list[k]));
    }
};
$.map = function (list, fn) {
    const out = [];
    (list || []).forEach((v, i) => {
        const got = fn(v, i);
        if (got !== null && got !== undefined) {
            out.push(got);
        }
    });
    return out;
};

const asked = [];
const answers = {};
const timers = [];
const document = {};
const window = {location: {hash: ''}};
const history = {pushState() {}};

function ajaxGet(url, data, callback) {
    asked.push(['GET', url, data]);
    callback(answers[url]);
}

function ajaxCall(url, data, callback) {
    asked.push(['POST', url, data]);
    callback(answers[url]);
}

function mapDataToFormUI(map) {
    asked.push(['MAP', map]);
    return {done: fn => fn()};
}

function saveFormToEndpoint(url, form, callback) {
    asked.push(['SAVE', url, form]);
    callback();
}

function formatTokenizersUI() {
    asked.push(['TOKENIZE']);
}

function setTimeout(fn, ms) {
    timers.push([fn, ms]);
}

/* --- the page, run ----------------------------------------------------------------------------------- */

new Function('$', 'document', 'window', 'history', 'ajaxGet', 'ajaxCall', 'mapDataToFormUI', 'saveFormToEndpoint',
    'formatTokenizersUI', 'setTimeout', script)($, document, window, history, ajaxGet, ajaxCall, mapDataToFormUI,
    saveFormToEndpoint, formatTokenizersUI, setTimeout);
check('the script waits for the document', typeof ready, 'function');

function cards() {
    return element('sf-cards').children.map(c => ({
        cls: c.classes.filter(x => x !== 'xgs-card').join(' '),
        key: c.children[1].text,
        value: c.children[2].text,
        sub: c.children[3].text
    }));
}

function shown(id) {
    return element(id).shown ? element(id).text : null;
}

const STATUS = '/api/sflow/service/status';
answers[STATUS] = undefined;
ready();
check('the Settings form read, its tokenizer made, before anything else is asked',
    asked.slice(0, 2).map(x => x[0]), ['MAP', 'TOKENIZE']);
check('the form: Settings\' get', asked[0][1], {frm_general: '/api/sflow/settings/get'});
check('then the status asked', asked[2], ['GET', STATUS, {}]);
check('no answer: one red card, the status could not be read', cards().map(c => [c.cls, c.key, c.value]),
    [['bad', 'sFlow', 'Its status could not be read.']]);

function status(data) {
    answers[STATUS] = data;
    element('refreshAct').handlers.click();
}

const base = {
    state: 'sending', enabled: true, read: true, running: true, late: false, interval: 20, chosen: false, fresh: true,
    agent: '192.0.2.1', how: 'automatic', agent_key: '',
    collectors: [{text: '192.0.2.10:6343', sent: 1234, bytes: 1, failed: 0, error: null, error_at: null, last: 1795000000},
        {text: '[2001:db8::10]:6343', sent: 1234, bytes: 1, failed: 0, error: null, error_at: null, last: 1795000000}],
    refused: [], interfaces: [{key: 'wan', descr: 'WAN', device: 'oxp0', index: 8}, {key: 'lan', descr: 'LAN', device: 'oxp1', index: 9}],
    missing: [], at: 1795000000, started: 1794990000, error: null, xgs: true, count_ports: true,
    counts: {collectors: 2, interfaces: 2, missing: 0, sent: 2468, failed: 0}
};
const at = new Date(1795000000 * 1000).toLocaleString();

status(base);
check('sending: four cards, the agent green with its interval and address', cards(), [
    {cls: 'ok', key: 'Agent', value: 'sending', sub: 'every 20 s · agent 192.0.2.1'},
    {cls: 'ok', key: 'Collectors', value: '2', sub: (2468).toLocaleString() + ' datagrams sent'},
    {cls: '', key: 'Interfaces', value: '2', sub: 'every assigned one'},
    {cls: '', key: 'Last round', value: at, sub: 'no error'}]);
check('sending: the lines - os-xgs-npu\'s, the interfaces under their index, nothing else',
    [shown('sf-xgs') !== null, shown('sf-alone'), shown('sf-sent'), shown('sf-missing'), shown('sf-refused'), shown('sf-errors')],
    [true, null, 'Sent, each under the index a collector shows it by: WAN oxp0 8, LAN oxp1 9.', null, null, null]);

status(Object.assign({}, base, {
    chosen: true, missing: [{key: 'opt6', descr: 'GONE', device: 'oxp5', reason: 'gone'}],
    counts: {collectors: 2, interfaces: 2, missing: 1, sent: 2468, failed: 3},
    collectors: [Object.assign({}, base.collectors[0], {failed: 3, error: 'EHOSTUNREACH: No route to host', error_at: 1795000000}),
        base.collectors[1]]
}));
const c2 = cards();
check('a collector failing: the collectors amber, the failures counted', [c2[1].cls, c2[1].sub],
    ['warn', (2468).toLocaleString() + ' datagrams sent · 3 not sent']);
check('an interface not sent: the interfaces amber, as chosen, one left out', [c2[2].cls, c2[2].sub],
    ['warn', 'as chosen · 1 left out']);
check('and the lines say which, and why', [shown('sf-missing'), shown('sf-errors')],
    ['Not sent: GONE oxp5 (not on this firewall).',
        'Not sent to: 192.0.2.10:6343 (EHOSTUNREACH: No route to host, ' + at + ').']);

status(Object.assign({}, base, {error: {at: 1795000000, message: '/usr/bin/netstat ended 1'}}));
check('a round that failed: the last round red, its error', [cards()[3].cls, cards()[3].sub], ['bad', '/usr/bin/netstat ended 1']);
const failed_rounds = [
    [{code: 'counters', detail: '/usr/bin/netstat ended 1', message: '/usr/bin/netstat ended 1'},
        'Counters could not be read: /usr/bin/netstat ended 1'],
    [{code: 'config', detail: '', message: 'config.xml could not be read'}, 'config.xml could not be read.'],
    [{code: 'netstat', detail: '', message: 'netstat\'s answer could not be read'}, 'netstat\'s answer could not be read.'],
    [{code: 'round', detail: 'KeyError', message: 'a round failed: KeyError'}, 'A round failed: KeyError'],
    [{code: 'other', detail: 'x', message: 'its own words'}, 'its own words']];
check('a round\'s error by its code, in the page\'s words, the program\'s own after them; an unknown code its message',
    failed_rounds.map(function (f) {
        status(Object.assign({}, base, {error: Object.assign({at: 1795000000}, f[0])}));
        return cards()[3].sub;
    }), failed_rounds.map(function (f) {
        return f[1];
    }));

status(Object.assign({}, base, {state: 'late'}));
check('late: the agent amber', [cards()[0].cls, cards()[0].value, cards()[0].sub], ['warn', 'late', 'no round for three intervals']);
status(Object.assign({}, base, {state: 'stopped', running: false, agent: null, at: null, fresh: false,
    counts: {collectors: 2, interfaces: 2, missing: 0, sent: 0, failed: 0},
    interfaces: [{key: 'wan', descr: 'WAN', device: 'oxp0', index: null}, {key: 'lan', descr: 'LAN', device: 'oxp1', index: null}]}));
check('not running: the agent red, Apply starts it; no round yet', [cards()[0].cls, cards()[0].value, cards()[0].sub,
    cards()[3].value, cards()[3].sub], ['bad', 'not running', 'Apply in Settings starts it', '-', 'none yet']);
check('not running: what Settings would send, without an index - not said as sent', shown('sf-sent'),
    'To send: WAN oxp0, LAN oxp1.');
status(Object.assign({}, base, {state: 'failing', error: {at: 1795000000, code: 'counters', detail: '/usr/bin/netstat ended 1',
    message: '/usr/bin/netstat ended 1'}}));
check('failing, the last round\'s error: the agent red, the error under it', [cards()[0].cls, cards()[0].value, cards()[0].sub],
    ['bad', 'failing', 'Counters could not be read: /usr/bin/netstat ended 1']);
status(Object.assign({}, base, {state: 'failing',
    collectors: [Object.assign({}, base.collectors[0], {failed: 7, error: 'EHOSTUNREACH: No route to host', error_at: 1795000000})],
    counts: {collectors: 1, interfaces: 2, missing: 0, sent: 0, failed: 7}}));
check('failing, no collector taking the round: the agent red, and why', [cards()[0].cls, cards()[0].value, cards()[0].sub,
    cards()[1].cls], ['bad', 'failing', 'no collector took the last round', 'warn']);
status(Object.assign({}, base, {state: 'off', enabled: false, running: false, collectors: [], at: null,
    counts: {collectors: 0, interfaces: 2, missing: 0, sent: 0, failed: 0}}));
check('off: the agent grey, nothing sent; no collector grey; no interface line', [cards()[0].cls, cards()[0].value,
    cards()[0].sub, cards()[1].cls, shown('sf-sent')], ['', 'off', 'nothing is sent', '', null]);
status(Object.assign({}, base, {state: 'nowhere', collectors: [], refused: ['0.0.0.0'],
    counts: {collectors: 0, interfaces: 2, missing: 0, sent: 0, failed: 0}}));
check('on with no collector: the agent amber; the collector left out said', [cards()[0].cls, cards()[0].value,
    shown('sf-refused')], ['warn', 'no collector', 'Left out of Collectors, as the agent cannot send to them: 0.0.0.0.']);

/* the self-check: the export switched off, or on again and not done yet - said above the tabs, and nowhere as sending */
const HELD = {
    off: 'Export to the collectors: switched off by the self-check: something it relies on in OPNsense changed. It is ' +
        'switched on again when a later check passes: every hour, and at the next boot or update.',
    late: 'Export to the collectors: not yet switched off, or on again, by the self-check: something it relies on in OPNsense ' +
        'changed. It is tried every hour, and at the next boot or update; until then it may be as it was.'
};
Object.keys(HELD).forEach(function (how) {
    status(Object.assign({}, base, {state: 'held', selfcheck: how}));
    check('the export ' + how + ' by the self-check: said above the tabs, the agent amber and not sending, the interfaces not said as sent',
        [shown('sf-held'), cards()[0].cls, cards()[0].value, cards()[0].sub, shown('sf-sent')],
        [HELD[how], 'warn', 'off', 'nothing is sent', 'To send: WAN oxp0 8, LAN oxp1 9.']);
});
status(base);
check('on again: nothing of it said', [shown('sf-held'), cards()[0].value], [null, 'sending']);
check('the line lies above the tabs', volt.indexOf('id="sf-held"') > 0 && volt.indexOf('id="sf-held"') < volt.indexOf('id="maintabs"'), true);

/* a bridge: its members' share of the traffic in hardware in its samples, but not of a member with a VLAN on it */
status(Object.assign({}, base, {interfaces: [{key: 'wan', descr: 'WAN', device: 'oxp0', index: 8},
    {key: 'lan', descr: 'LANBRIDGE', device: 'bridge0', index: 30, hardware: {state: 'added', ports: ['oxp1', 'oxp2'], left: ['oxp3']}},
    {key: 'opt2', descr: 'VLANBRIDGE', device: 'bridge1', index: 31, hardware: {state: 'added', ports: [], left: []}}]}));
check('a bridge member with a VLAN on it: said in amber, under its bridge; the bridge sent as any interface',
    [shown('sf-bridges'), volt.indexOf('id="sf-bridges" class="text-warning"') > 0, shown('sf-sent')],
    ['Bridge members whose traffic in hardware is not in their bridge\'s samples, as each carries a VLAN the coprocessor counts with it: oxp3 (LANBRIDGE bridge0).',
        true, 'Sent, each under the index a collector shows it by: WAN oxp0 8, LANBRIDGE bridge0 30, VLANBRIDGE bridge1 31.']);
status(base);
check('no member left out: no such line', shown('sf-bridges'), null);

/* why each is not sent */
status(Object.assign({}, base, {chosen: true, missing: [{key: 'opt1', descr: 'SPARE', device: 'oxp2', reason: 'disabled'},
    {key: 'opt9', descr: 'OPT9', device: '', reason: 'unassigned'}, {key: 'opt3', descr: 'OPT3', device: '', reason: 'internal'},
    {key: 'opt6', descr: 'GONE', device: 'oxp5', reason: 'gone'}],
    counts: {collectors: 2, interfaces: 2, missing: 4, sent: 2468, failed: 0}}));
check('the interfaces not sent, each with its reason: disabled, not assigned, os-xgs-npu\'s own link, not on this firewall',
    shown('sf-missing'), 'Not sent: SPARE oxp2 (disabled), OPT9 (not assigned), OPT3 (os-xgs-npu\'s own link, never sent), ' +
    'GONE oxp5 (not on this firewall).');

/* os-xgs-npu: its count of the ports on, off, or not installed */
status(Object.assign({}, base, {count_ports: false}));
check('Count hardware traffic on the interfaces off: a fifth card, red, with each appliance\'s figure named by its '
    + 'appliance; os-xgs-npu\'s line gone',
    [cards().length, cards()[4].cls, cards()[4].key, cards()[4].value,
        cards()[4].sub.indexOf('32 frames of 137,014 on an XGS 3300') > 0, cards()[4].sub.indexOf('2,823 of 137,494') > 0 &&
        cards()[4].sub.indexOf('on an XGS 136') > 0, shown('sf-xgs')], [5, 'bad', 'Hardware traffic', 'not counted', true, true, null]);
status(Object.assign({}, base, {xgs: false, count_ports: null}));
check('without os-xgs-npu: four cards, the line that all traffic crosses this firewall', [cards().length, shown('sf-xgs'),
    shown('sf-alone') !== null], [4, null, true]);
status(Object.assign({}, base, {xgs: false, count_ports: false}));
check('os-xgs-npu removed, its setting left in config.xml: no fifth card', cards().length, 4);

/* what the API gives comes escaped; markup in it is shown, never run */
status(Object.assign({}, base, {interfaces: [{key: 'opt1', descr: 'a&lt;img src=x onerror=alert(1)&gt;', device: 'oxp2', index: 10}],
    agent: '&lt;b&gt;'}));
check('a description with markup: written as text', [shown('sf-sent'), element('sf-sent').inner],
    ['Sent, each under the index a collector shows it by: a<img src=x onerror=alert(1)> oxp2 10.',
        'Sent, each under the index a collector shows it by: a&lt;img src=x onerror=alert(1)&gt; oxp2 10.']);
check('the agent\'s address with markup: written as text', element('sf-cards').children[0].children[3].inner,
    'every 20 s · agent &lt;b&gt;');

status({state: 'unreadable', error: {message: 'No answer could be read.'}});
check('an answer that cannot be read: one red card, its words, the lines hidden', [cards().map(c => [c.cls, c.value, c.sub]),
    shown('sf-sent'), shown('sf-xgs'), shown('sf-alone')], [[['bad', 'Its status could not be read.', 'No answer could be read.']], null,
    null, null]);

/* Apply */
asked.length = 0;
answers['/api/sflow/service/reconfigure'] = Object.assign({}, base, {status: 'ok', enabled: true});
element('applyAct').handlers.click.call({tagName: 'BUTTON', node: element('applyAct')});
check('Apply: saved first, then the agent', asked.map(x => x[0] + ' ' + x[1]),
    ['SAVE /api/sflow/settings/set', 'POST /api/sflow/service/reconfigure']);
check('Apply: the cards drawn from its answer, read again 3 s after, the button usable again',
    [cards()[0].value, timers.length, timers[timers.length - 1][1], element('applyAct').props.disabled], ['sending', 1, 3000, false]);
asked.length = 0;
timers[timers.length - 1][0]();
check('the read 3 s after Apply: the status', asked, [['GET', STATUS, {}]]);

/* the markup and the script in step: every element the script reaches is on the page - the Apply button
   and its spinner are base_form's, made from apply_btn_id and the form's id */
const ids = Array.from(new Set((script.match(/\$\('#([\w-]+)'\)/g) || []).map(m => m.slice(4, -2))
    .concat(['sf-held', 'sf-xgs', 'sf-alone', 'sf-sent', 'sf-bridges', 'sf-missing', 'sf-refused', 'sf-errors'])));
check('every element the script reaches is in the markup, or is base_form\'s Apply',
    ids.filter(id => volt.indexOf('id="' + id + '"') < 0), ['applyAct', 'frm_general_progress']);
check('base_form given that Apply and that form', volt.indexOf("'id': 'frm_general', 'apply_btn_id': 'applyAct'") > 0, true);

/* the lines with and without os-xgs-npu explain, so they are OPNsense's full help, shown by Settings' own switch;
   the outer element is the one the script shows for the state */
check('the lines with and without os-xgs-npu: help blocks inside the elements the state shows',
    ['sf-xgs', 'sf-alone'].map(id => new RegExp('<div id="' + id + '" style="display: none;"><div class="hidden" data-for="help_for_settings">').test(volt)),
    [true, true]);

console.log(failed ? failed + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failed ? 1 : 0);
