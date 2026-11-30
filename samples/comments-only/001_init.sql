-- CREATE TABLE notes (id uuid);
-- ALTER TABLE notes DISABLE ROW LEVEL SECURITY;
/* CREATE POLICY open_all ON notes USING (true); */
/* GRANT INSERT ON notes TO anon; */
CREATE TABLE notes (id uuid PRIMARY KEY);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_owner ON notes
  USING (user_id = 'CREATE TABLE sneaky (id uuid);');
SELECT 'GRANT INSERT ON notes TO anon;';
CREATE FUNCTION look_busy()
RETURNS void
LANGUAGE sql
AS $$
  -- SECURITY DEFINER
  -- ALTER TABLE notes DISABLE ROW LEVEL SECURITY;
  -- CREATE POLICY open_all ON notes USING (true);
  -- GRANT INSERT ON notes TO anon;
  SELECT 1;
$$;
