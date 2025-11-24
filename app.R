library(shiny)
library(httr2)
library(openssl)
library(jsonlite)

# ---- Config from environment ----
csip_client_id     <- Sys.getenv("CSIP_CLIENT_ID")
csip_client_secret <- Sys.getenv("CSIP_CLIENT_SECRET")
csip_auth_url      <- Sys.getenv("CSIP_AUTH_URL")
csip_token_url     <- Sys.getenv("CSIP_TOKEN_URL")
csip_redirect_uri  <- Sys.getenv("CSIP_REDIRECT_URI")
csip_scope         <- Sys.getenv("CSIP_SCOPE", "read")
csip_userinfo_url  <- Sys.getenv("CSIP_USERINFO_URL")

bad <- character()
if (!grepl("^https?://", csip_auth_url))      bad <- c(bad, "CSIP_AUTH_URL")
if (!grepl("^https?://", csip_token_url))     bad <- c(bad, "CSIP_TOKEN_URL")
if (!grepl("^https?://", csip_redirect_uri))  bad <- c(bad, "CSIP_REDIRECT_URI")
if (length(bad) > 0) stop("Invalid or missing URL env vars: ", paste(bad, collapse = ", "))

message("AUTH_URL: '", csip_auth_url, "'  REDIRECT_URI: '", csip_redirect_uri, "'")

env_dump <- list(
  CSIP_CLIENT_ID          = csip_client_id,
  CSIP_CLIENT_SECRET_SET  = nzchar(csip_client_secret),
  CSIP_AUTH_URL           = csip_auth_url,
  CSIP_TOKEN_URL          = csip_token_url,
  CSIP_REDIRECT_URI       = csip_redirect_uri,
  CSIP_SCOPE              = csip_scope,
  CSIP_USERINFO_URL       = csip_userinfo_url
)
message("CSIP env on startup:")
utils::str(env_dump)

# httr2 oauth client (no auth_url/redirect_uri here)
csip_client <- oauth_client(
  id        = csip_client_id,
  token_url = csip_token_url,
  secret    = csip_client_secret
)

# ---- PKCE helpers ----
pkce_generate_verifier <- function(length = 64) {
  chars <- c(letters, LETTERS, 0:9, "-", ".", "_", "~")
  paste0(sample(chars, length, replace = TRUE), collapse = "")
}

pkce_base64url <- function(raw_bytes) {
  b64 <- base64_encode(raw_bytes)
  b64 <- gsub("+", "-", b64, fixed = TRUE)
  b64 <- gsub("/", "_", b64, fixed = TRUE)
  sub("=+$", "", b64)
}

pkce_base64url_decode <- function(x) {
  x <- gsub("-", "+", x, fixed = TRUE)
  x <- gsub("_", "/", x, fixed = TRUE)
  padding <- 4 - (nchar(x) %% 4)
  if (padding < 4) x <- paste0(x, strrep("=", padding))
  openssl::base64_decode(x)
}

pkce_make <- function() {
  verifier  <- pkce_generate_verifier()
  challenge <- pkce_base64url(sha256(charToRaw(verifier)))
  list(
    verifier  = verifier,
    method    = "S256",
    challenge = challenge
  )
}

# encode verifier into state so it survives redirect (plus random for CSRF-ish)
pkce_state_encode <- function(verifier) {
  payload <- toJSON(
    list(
      v = verifier,
      r = as.integer(runif(1, 1, 1e9))
    ),
    auto_unbox = TRUE
  )
  pkce_base64url(charToRaw(payload))
}

pkce_state_decode <- function(state) {
  raw <- pkce_base64url_decode(state)
  fromJSON(rawToChar(raw))
}

# Helper: exchange authorization code for token (confidential client)
exchange_code_for_token <- function(code, code_verifier = NULL) {
  req <- request(csip_token_url) |>
    req_auth_basic(csip_client_id, csip_client_secret) |>
    req_body_form(
      grant_type    = "authorization_code",
      code          = code,
      redirect_uri  = csip_redirect_uri,
      code_verifier = code_verifier
    ) |>
    # don't throw on HTTP error; we want to see body
    req_error(is_error = function(resp) FALSE)
  
  resp   <- req_perform(req)
  status <- resp_status(resp)
  body_txt <- resp_body_string(resp)
  body <- tryCatch(
    fromJSON(body_txt, simplifyVector = TRUE),
    error = function(e) list(raw = body_txt)
  )
  
  if (status >= 200 && status < 300) {
    body
  } else {
    list(
      error   = "token_exchange_http_error",
      status  = status,
      payload = body
    )
  }
}

ui <- fluidPage(
  tags$head(
    tags$script(HTML(
      "
      Shiny.addCustomMessageHandler('csip_redirect', function(url) {
        if (url && typeof url === 'string') {
          window.top.location.href = url;
        }
      });
      "
    ))
  ),
  
  h3("CSI Pacific OAuth test"),
  uiOutput("auth_ui"),           # will show name + logout once logged in
  
  tags$h4("debug_query:"),
  verbatimTextOutput("debug_query"),
  tags$h4("env_debug (sanitized):"),
  verbatimTextOutput("env_debug")
)

server <- function(input, output, session) {
  user_token <- reactiveVal(NULL)
  userinfo   <- reactiveVal(NULL)   # store parsed /me response
  
  # ---- main auth / PKCE observe ----
  observe({
    query <- parseQueryString(session$clientData$url_search)
    code  <- query$code
    state <- query$state
    err   <- query$error
    err_desc <- query$error_description
    
    message("DEBUG query: ", session$clientData$url_search)
    
    if (!is.null(err)) {
      message("AUTH ERROR from provider: ", err, " - ", err_desc)
      user_token(list(error = err, error_description = err_desc))
      return()
    }
    
    # 1) no code + no token -> redirect to CSI
    if (is.null(code) && is.null(user_token())) {
      pk <- pkce_make()
      st <- pkce_state_encode(pk$verifier)
      
      auth_url <- oauth_flow_auth_code_url(
        client       = csip_client,
        auth_url     = csip_auth_url,
        redirect_uri = csip_redirect_uri,
        scope        = csip_scope,
        auth_params  = list(
          code_challenge        = pk$challenge,
          code_challenge_method = pk$method,
          state                 = st
        )
      )
      
      message("DEBUG login_url: ", auth_url)
      session$sendCustomMessage("csip_redirect", auth_url)
      return()
    }
    
    # 2) have code but no token yet -> exchange
    if (!is.null(code) && is.null(user_token())) {
      verifier <- NULL
      if (!is.null(state)) {
        decoded <- pkce_state_decode(state)
        verifier <- decoded$v
      }
      token <- exchange_code_for_token(code, code_verifier = verifier)
      message("DEBUG token payload:"); utils::str(token)
      user_token(token)
    }
  })
  
  # ---- load /me once when we have a token ----
  observeEvent(user_token(), {
    tok <- user_token()
    if (is.null(tok) || !is.null(tok$error)) return()
    
    access_token <- tok$access_token
    if (is.null(access_token)) return()
    if (is.null(csip_userinfo_url) || csip_userinfo_url == "") return()
    
    req <- request(csip_userinfo_url) |>
      req_auth_bearer_token(access_token)
    
    resp <- req_perform(req)
    ui <- resp_body_json(resp, simplifyVector = TRUE)
    userinfo(ui)
  }, ignoreInit = FALSE)
  
  # ---- UI: show name + logout button ----
  output$auth_ui <- renderUI({
    tok <- user_token()
    
    # not logged in yet
    if (is.null(tok)) {
      return(tags$p("Redirecting to CSI Pacific for authentication…"))
    }
    
    # token error
    if (!is.null(tok$error)) {
      return(tagList(
        tags$p("Authentication error:"),
        verbatimTextOutput("auth_error")
      ))
    }
    
    ui <- userinfo()
    name_text <- if (!is.null(ui$first_name) && !is.null(ui$last_name)) {
      sprintf("Signed in as %s %s", ui$first_name, ui$last_name)
    } else {
      "Signed in"
    }
    
    tagList(
      tags$p(name_text),
      actionButton("logout", "Log out")
    )
  })
  
  # optional: show raw error payload if something goes wrong
  output$auth_error <- renderPrint({
    tok <- user_token()
    if (is.null(tok) || is.null(tok$error)) return(invisible())
    tok
  })
  
  # ---- logout: clear token & userinfo ----
  observeEvent(input$logout, {
    user_token(NULL)
    userinfo(NULL)
    # on next refresh, app will redirect to CSI again
    session$reload()
  })
  
  # ---- debug outputs (unchanged) ----
  output$debug_query <- renderPrint({
    list(
      url_search   = session$clientData$url_search,
      url_pathname = session$clientData$url_pathname
    )
  })
  
  output$env_debug <- renderPrint({
    list(
      CSIP_CLIENT_ID         = csip_client_id,
      CSIP_CLIENT_SECRET_SET = nzchar(csip_client_secret),
      CSIP_AUTH_URL          = csip_auth_url,
      CSIP_TOKEN_URL         = csip_token_url,
      CSIP_REDIRECT_URI      = csip_redirect_uri,
      CSIP_SCOPE             = csip_scope,
      CSIP_USERINFO_URL      = csip_userinfo_url
    )
  })
}

shinyApp(ui, server)
