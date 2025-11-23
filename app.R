library(shiny)
library(httr2)

# ---- Config from environment ----
csip_client_id     <- Sys.getenv("CSIP_CLIENT_ID")
csip_client_secret <- Sys.getenv("CSIP_CLIENT_SECRET")
csip_auth_url      <- Sys.getenv("CSIP_AUTH_URL")
csip_token_url     <- Sys.getenv("CSIP_TOKEN_URL")
csip_redirect_uri  <- Sys.getenv("CSIP_REDIRECT_URI")
csip_scope         <- Sys.getenv("CSIP_SCOPE", "openid profile email")
csip_userinfo_url  <- Sys.getenv("CSIP_USERINFO_URL")

# httr2 oauth client (no auth_url/redirect_uri args here)
csip_client <- oauth_client(
  id        = csip_client_id,
  token_url = csip_token_url,
  secret    = csip_client_secret
)

# Helper: exchange authorization code for token (confidential client)
exchange_code_for_token <- function(code) {
  request(csip_token_url) |>
    req_body_form(
      grant_type    = "authorization_code",
      code          = code,
      redirect_uri  = csip_redirect_uri
    ) |>
    # Confidential client: client_id + client_secret in basic auth
    req_auth_basic(csip_client_id, csip_client_secret) |>
    req_perform() |>
    resp_body_json()
}

ui <- fluidPage(
  uiOutput("auth_ui"),
  verbatimTextOutput("whoami")
)

server <- function(input, output, session) {
  
  # store token payload in the Shiny session
  user_token <- reactiveVal(NULL)
  
  # 1) On each session, check if we've been redirected back with ?code=...
  observe({
    query <- parseQueryString(session$clientData$url_search)
    code  <- query$code
    
    if (!is.null(code) && is.null(user_token())) {
      # exchange code for tokens
      token <- exchange_code_for_token(code)
      user_token(token)
    }
  })
  
  # 2) UI: login vs logged in
  output$auth_ui <- renderUI({
    if (is.null(user_token())) {
      # Build login URL to CSI
      login_url <- oauth_flow_auth_code_url(
        client       = csip_client,
        auth_url     = csip_auth_url,
        redirect_uri = csip_redirect_uri,
        scope        = csip_scope
      )
      
      tags$a(href = login_url, "Log in with CSI Pacific")
    } else {
      tagList(
        tags$p("Logged in via CSI Pacific"),
        actionButton("logout", "Log out")
      )
    }
  })
  
  # 3) Example: show userinfo from access token
  output$whoami <- renderPrint({
    token <- user_token()
    if (is.null(token)) return("Not logged in")
    
    access_token <- token$access_token
    if (is.null(access_token)) return(token)  # debug: show raw payload
    
    if (is.null(csip_userinfo_url) || csip_userinfo_url == "") {
      return(list(message = "No CSIP_USERINFO_URL set", token = token))
    }
    
    req <- request(csip_userinfo_url) |>
      req_auth_bearer_token(access_token)
    
    resp <- req_perform(req)
    resp_body_json(resp)
  })
  
  # 4) Logout: clear token (optional URL cleanup)
  observeEvent(input$logout, {
    user_token(NULL)
    # Optional: just reload the page w/o ?code=. Comment out if you don't have JS handler.
    # session$sendCustomMessage("reload", list())
  })
}

shinyApp(ui, server)
