-- Core types, and the Drive container types that M5's Drive installation adopts (OQ-M2-3).
INSERT INTO resource_types
  (type_name, schema_version, container, accepted_child_types, content_binding, trashable, visibility, declared_by)
VALUES
  ('core.tenant',  1, false, '{}',                           'none', false, 'app_private', 'core'),
  ('core.space',   1, true,  '{drive.folder,drive.file}',    'none', true,  'shared',      'core'),
  ('drive.folder', 1, true,  '{drive.folder,drive.file}',    'none', true,  'shared',      'core-preview'),
  ('drive.file',   1, false, '{}',                           'none', true,  'shared',      'core-preview')
ON CONFLICT (type_name) DO NOTHING;
