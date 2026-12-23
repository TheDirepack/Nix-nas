# shellcheck shell=bash
check_mutation opjournalrule '/^func Decide(/,/^}/ s/if !fingerprintOK {/if false {/' 'res == OpenSpec('
check_mutation opjournalrule '/^func Decide(/,/^}/ s/if manual {/if false {/' 'res == OpenSpec('
check_mutation opjournalrule '/^func Decide(/,/^}/ s/if !schemaOK {/if false {/' 'res == OpenSpec('
check_mutation opjournalrule '/^func DecideAcknowledge/,/^}/ s/if !awaiting {/if false {/' 'res == AcknowledgeSpec('
