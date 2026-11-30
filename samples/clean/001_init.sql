-- clean public-schema migrations
CREATE TABLE notes (
  id uuid PRIMARY KEY,
  body text
);

CREATE TABLE invoices (
  id uuid PRIMARY KEY,
  total int
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_owner ON notes
  FOR ALL
  USING (user_id = auth.uid())
  WITH CHECK (user_id = auth.uid());

CREATE POLICY invoices_owner ON invoices
  FOR SELECT
  USING (user_id = auth.uid());

GRANT SELECT ON TABLE notes TO anon, authenticated;
GRANT SELECT ON TABLE invoices TO authenticated;

CREATE OR REPLACE FUNCTION public.touch_notes(uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.touch_notes(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.touch_notes(uuid) FROM anon;
REVOKE ALL ON FUNCTION public.touch_notes(uuid) FROM authenticated;
