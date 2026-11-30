CREATE TABLE notes (id uuid PRIMARY KEY);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_owner ON notes USING (user_id = auth.uid());

CREATE FUNCTION touch_notes()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
AS $$ SELECT 1; $$;

REVOKE ALL ON FUNCTION touch_notes() FROM PUBLIC;
REVOKE ALL ON FUNCTION touch_notes() FROM anon;
REVOKE ALL ON FUNCTION touch_notes() FROM authenticated;
