ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
DROP POLICY open_all ON notes;
CREATE POLICY notes_owner ON notes USING (user_id = auth.uid());
REVOKE INSERT ON notes FROM anon;
ALTER FUNCTION touch_notes() SET search_path = public;
REVOKE ALL ON FUNCTION touch_notes() FROM PUBLIC;
REVOKE ALL ON FUNCTION touch_notes() FROM anon;
REVOKE ALL ON FUNCTION touch_notes() FROM authenticated;
