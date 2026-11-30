- A report's `sha256` for a file is now the hash of its decoded text, the
  same thing `sonda upload` hashes again, so a Vue component (analyzed as
  its `<script>` block), a file with lone carriage returns and Python using
  `lazy import` or type parameter defaults no longer stop an upload with
  "changed since the scan". A Latin-1 Python file uploads too.
