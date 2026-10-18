// Dokumenty – zasób, na którym różnią się uprawnienia ról Redaktor / Czytelnik / Audytor.
const express = require('express');
const { db } = require('../db');
const { protect } = require('../middleware/auth');

const router = express.Router();

function validate(body) {
  const { title, content } = body ?? {};
  if (typeof title !== 'string' || !title.trim() || title.length > 200) return 'Tytuł: 1–200 znaków.';
  if (typeof content !== 'string' || content.length > 20000) return 'Treść: maks. 20000 znaków.';
  return null;
}

router.get('/documents', ...protect('documents.read'), (req, res) => {
  res.json(
    db
      .prepare(
        `SELECT d.id, d.title, d.content, d.updated_at AS updatedAt, u.login AS author
         FROM documents d LEFT JOIN users u ON u.id = d.author_id ORDER BY d.id`
      )
      .all()
  );
});

router.post('/documents', ...protect('documents.write'), (req, res) => {
  const error = validate(req.body);
  if (error) return res.status(400).json({ error });
  const now = Date.now();
  db.prepare('INSERT INTO documents (title, content, author_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?)').run(
    req.body.title.trim(),
    req.body.content,
    req.user.id,
    now,
    now
  );
  res.status(201).json({ ok: true });
});

router.put('/documents/:id', ...protect('documents.write'), (req, res) => {
  const error = validate(req.body);
  if (error) return res.status(400).json({ error });
  const r = db
    .prepare('UPDATE documents SET title = ?, content = ?, author_id = ?, updated_at = ? WHERE id = ?')
    .run(req.body.title.trim(), req.body.content, req.user.id, Date.now(), Number(req.params.id));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono dokumentu.' });
  res.json({ ok: true });
});

router.delete('/documents/:id', ...protect('documents.write'), (req, res) => {
  const r = db.prepare('DELETE FROM documents WHERE id = ?').run(Number(req.params.id));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono dokumentu.' });
  res.json({ ok: true });
});

module.exports = router;
