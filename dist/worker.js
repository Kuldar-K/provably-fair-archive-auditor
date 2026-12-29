/* PFA Worker — runs archive parsing, the three-layer audit, the seed-pair
 * range scanner and file hashing off the main thread. Zero network access:
 * all libraries are local importScripts files. */
/* global importScripts, PFA */
importScripts('archive.js', 'crypto.js', 'parsers.js', 'engine.js', 'sample.js');

function post(msg) { self.postMessage(msg); }

self.onmessage = function (ev) {
  var msg = ev.data || {};
  var id = msg.id;
  if (msg.type === 'import') {
    var files = msg.files || [];
    PFA.Engine.importFiles(files, msg.mapping || null, {
      houseEdge: msg.houseEdge,
      onProgress: function (p) { post({ id: id, type: 'progress', progress: p }); }
    }).then(function (res) {
      post({ id: id, ok: true, result: res });
    }).catch(function (err) {
      post({ id: id, ok: false, error: String(err && err.message || err) });
    });
    return;
  }
  if (msg.type === 'scan') {
    try {
      var res = PFA.Engine.scanRange(msg.params || {});
      post({ id: id, ok: true, result: res });
    } catch (err) {
      post({ id: id, ok: false, error: String(err && err.message || err) });
    }
    return;
  }
  post({ id: id, ok: false, error: 'Unknown message type: ' + msg.type });
};
