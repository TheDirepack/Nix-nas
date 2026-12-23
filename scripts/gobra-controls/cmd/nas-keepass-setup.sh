# shellcheck shell=bash
check_mutation main 's/n < 0 || n > 1024 {/n < 0 || n > 1025 {/' 'n <= 1024' 'Loop invariant might not be established'
check_mutation main 's/exitMismatch = 3/exitMismatch = 4/' 'res <= 3'
check_mutation main 's/^\tdataset := setupkp.DatasetUnknown$/\tdataset := setupkp.DatasetUnencrypted/' 'dataset == setupkp.DatasetUnencrypted ==> *datasetFlag == "unencrypted"' 'Assert might fail'
check_mutation main 's/mode = setupkp.VerifyOnly/mode = setupkp.Create/' 'mode == setupkp.Create ==> *modeFlag == "create"' 'Assert might fail'
check_mutation main 's/^\treturn code$/\treturn exitOK/' 'res == code'
