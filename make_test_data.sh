#!/bin/bash
export RCLONE_PASSWORD_COMMAND=
export RCLONE_CONFIG=/dev/null

rclone copy ./test/milky-way-nasa.jpg ':crypt,password='"$(rclone obscure test)"',remote=test/encrypted:'